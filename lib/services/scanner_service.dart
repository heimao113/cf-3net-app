import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';

import '../models/ip_result.dart';

class CandidateIp {
  final String ip;
  final int port;
  final String tag;

  const CandidateIp(this.ip, {this.port = 443, this.tag = ''});
}

class ScannerConfig {
  final int concurrency;
  final int localTopN;
  final int globalpingDelaySec;
  final bool enableMtrRoute;
  final bool skipLocalPrescreen;
  final String globalpingToken;

  const ScannerConfig({
    this.concurrency = 30,
    this.localTopN = 8,
    this.globalpingDelaySec = 3,
    this.enableMtrRoute = false,
    this.skipLocalPrescreen = false,
    this.globalpingToken = '',
  });
}

class ScannerService {
  static const String _gpBase = 'https://api.globalping.io/v1';
  static const Set<int> _ctAsns = {4134, 4809, 4812, 4816, 134774};
  static const Set<int> _cuAsns = {4837, 9929, 17621, 17622, 17623, 17816};
  static const Set<int> _cmAsns = {
    9808,
    24400,
    24444,
    24445,
    56040,
    56041,
    56042,
    56044,
    56046,
    56047,
    56048,
    58453,
    58807,
  };

  bool _cancelled = false;

  void cancel() {
    _cancelled = true;
  }

  /// 从自由文本 / CSV / CIDR 中提取候选 IP
  static List<CandidateIp> parseCandidates(
    String rawText, {
    int samplePerCidr = 6,
    int maxTotal = 180,
  }) {
    final rng = Random();
    final ipRegex = RegExp(
      r'\b((?:\d{1,3}\.){3}\d{1,3})(?:/(\d{1,2}))?(?::(\d{2,5}))?\b',
    );
    final seen = <String>{};
    final out = <CandidateIp>[];

    for (final line in rawText.split(RegExp(r'\r?\n'))) {
      if (out.length >= maxTotal) break;
      final trimmed = line.trim();
      if (trimmed.isEmpty || trimmed.startsWith('#')) continue;

      final match = ipRegex.firstMatch(trimmed);
      if (match == null) continue;
      final ipStr = match.group(1)!;
      final maskStr = match.group(2);
      final port = int.tryParse(match.group(3) ?? '443') ?? 443;

      final parts = ipStr.split('.').map(int.tryParse).toList();
      if (parts.length != 4 || parts.any((e) => e == null || e < 0 || e > 255)) {
        continue;
      }

      if (maskStr != null) {
        final mask = int.tryParse(maskStr) ?? 24;
        if (mask >= 8 && mask <= 30) {
          final sampled = _sampleFromCidr(ipStr, mask, samplePerCidr, rng);
          for (final s in sampled) {
            if (out.length >= maxTotal) break;
            if (seen.add(s)) {
              out.add(CandidateIp(s, port: port, tag: '$ipStr/$mask'));
            }
          }
          continue;
        }
      }

      if (seen.add(ipStr)) {
        out.add(CandidateIp(ipStr, port: port));
      }
    }
    return out;
  }

  static List<String> _sampleFromCidr(
    String baseIp,
    int prefixLen,
    int count,
    Random rng,
  ) {
    final octets = baseIp.split('.').map(int.parse).toList();
    final ipInt =
        (octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3];
    final hostBits = 32 - prefixLen;
    final maskInt = hostBits == 32 ? 0 : (0xFFFFFFFF << hostBits) & 0xFFFFFFFF;
    final netStart = ipInt & maskInt;
    final totalHosts = 1 << hostBits;
    if (totalHosts <= 2) return [baseIp];

    final result = <String>{};
    final maxAttempts = count * 8;
    for (var i = 0; i < maxAttempts && result.length < count; i++) {
      final offset = 1 + rng.nextInt(totalHosts - 2);
      final v = netStart + offset;
      final s =
          '${(v >> 24) & 0xFF}.${(v >> 16) & 0xFF}.${(v >> 8) & 0xFF}.${v & 0xFF}';
      result.add(s);
    }
    return result.toList();
  }

  /// 生成内置模式的候选列表
  static List<CandidateIp> buildPresetCandidates(String mode) {
    final rng = Random();
    if (mode == 'seeds') {
      return BuiltinCidrs.verifiedSeeds
          .map((e) => CandidateIp(e['ip']!, tag: e['tag']!))
          .toList();
    }
    if (mode == 'premium_cidr') {
      final list = <CandidateIp>[];
      for (final item in BuiltinCidrs.premium3Net) {
        final parts = item['cidr']!.split('/');
        final ips = _sampleFromCidr(parts[0], int.parse(parts[1]), 6, rng);
        for (final ip in ips) {
          list.add(CandidateIp(ip, tag: item['tag']!));
        }
      }
      return list;
    }
    // cloudflare_official
    final list = <CandidateIp>[];
    for (final cidr in BuiltinCidrs.cloudflareOfficial) {
      final parts = cidr.split('/');
      final ips = _sampleFromCidr(parts[0], int.parse(parts[1]), 8, rng);
      for (final ip in ips) {
        list.add(CandidateIp(ip, tag: 'CF官方'));
      }
    }
    return list;
  }

  /// 完整执行：本地并发 TCP 初筛 -> Globalping 三网实测（Ping 或 MTR）
  Future<List<IpScanResult>> runFullScan({
    required List<CandidateIp> candidates,
    required ScannerConfig config,
    required void Function(String log) onLog,
    required void Function(double progress) onProgress,
    required void Function(IpScanResult result) onItemResult,
  }) async {
    _cancelled = false;
    if (candidates.isEmpty) return [];

    // 阶段 1：本地并发 TCP 握手初筛
    final List<(CandidateIp, double?)> selected = [];
    if (config.skipLocalPrescreen) {
      onLog('已跳过本地初筛，按 /24 去重选取前 ${config.localTopN} 个进入三网实测...');
      final seen24 = <String>{};
      for (final c in candidates) {
        final net24 = _net24Of(c.ip);
        if (seen24.add(net24)) {
          selected.add((c, null));
          if (selected.length >= config.localTopN) break;
        }
      }
      onProgress(0.3);
    } else {
      onLog('阶段 1/2：本地并发初筛 ${candidates.length} 个候选 IP (并发 ${config.concurrency})...');
      final localHits = <(CandidateIp, double)>[];
      var done = 0;

      // 分批并发，避免把手机或路由器连接数打爆
      for (var i = 0; i < candidates.length; i += config.concurrency) {
        if (_cancelled) break;
        final batch = candidates.sublist(
          i,
          min(i + config.concurrency, candidates.length),
        );
        final rtts = await Future.wait(
          batch.map((c) => _tcpPing(c.ip, c.port)),
        );
        for (var j = 0; j < batch.length; j++) {
          final rtt = rtts[j];
          if (rtt != null) {
            localHits.add((batch[j], rtt));
          }
        }
        done += batch.length;
        onProgress(0.3 * (done / candidates.length));
      }

      localHits.sort((a, b) => a.$2.compareTo(b.$2));
      onLog('本地连通 ${localHits.length}/${candidates.length} 个，按 /24 去重取最优前 ${config.localTopN} 个。');

      final seen24 = <String>{};
      for (final item in localHits) {
        final net24 = _net24Of(item.$1.ip);
        if (seen24.add(net24)) {
          selected.add((item.$1, item.$2));
          if (selected.length >= config.localTopN) break;
        }
      }
    }

    if (selected.isEmpty || _cancelled) {
      onLog(_cancelled ? '任务已手动停止。' : '未发现本地连通 IP，建议关闭代理或开启“跳过本地初筛”。');
      return [];
    }

    // 阶段 2：Globalping 远程三网实测
    final modeName = config.enableMtrRoute ? 'MTR 三网路由识别' : 'Ping 三网延迟丢包';
    onLog('阶段 2/2：启动 Globalping $modeName（共 ${selected.length} 个，间隔 ${config.globalpingDelaySec}s 防风控）...');

    final results = <IpScanResult>[];
    for (var i = 0; i < selected.length; i++) {
      if (_cancelled) {
        onLog('任务已停止，保留已完成结果。');
        break;
      }
      final cand = selected[i].$1;
      final localMs = selected[i].$2;
      onLog('(${i + 1}/${selected.length}) 正在三网实测 ${cand.ip} ...');

      try {
        final res = await _testViaGlobalping(
          cand: cand,
          localMs: localMs,
          useMtr: config.enableMtrRoute,
          token: config.globalpingToken,
        );
        results.add(res);
        onItemResult(res);
        onLog(
          '  -> ${res.ip} | 电信:${_fmt(res.ctMs, res.ctLoss, res.ctRoute)} '
          '| 联通:${_fmt(res.cuMs, res.cuLoss, res.cuRoute)} '
          '| 移动:${_fmt(res.cmMs, res.cmLoss, res.cmRoute)} [${res.grade}]',
        );
      } on _RateLimitException {
        onLog('[防风控] 触发 Globalping 429 限流，已自动熔断保护配额（可在设置页填入免费 Globalping Token 提额）。');
        break;
      } catch (e) {
        onLog('  -> ${cand.ip} 探测异常: $e');
      }

      onProgress(0.3 + 0.7 * ((i + 1) / selected.length));
      if (i + 1 < selected.length && !_cancelled) {
        await Future.delayed(Duration(seconds: config.globalpingDelaySec));
      }
    }

    results.sort((a, b) => a.score.compareTo(b.score));
    onProgress(1.0);
    onLog('全部测速完成，有效结果 ${results.length} 条。');
    return results;
  }

  Future<double?> _tcpPing(String ip, int port) async {
    final sw = Stopwatch()..start();
    try {
      final sock = await Socket.connect(
        ip,
        port,
        timeout: const Duration(milliseconds: 1500),
      );
      sw.stop();
      sock.destroy();
      return double.parse((sw.elapsedMicroseconds / 1000.0).toStringAsFixed(1));
    } catch (_) {
      return null;
    }
  }

  Future<IpScanResult> _testViaGlobalping({
    required CandidateIp cand,
    required double? localMs,
    required bool useMtr,
    required String token,
  }) async {
    final locs = [
      {'country': 'CN', 'asn': 4134, 'limit': useMtr ? 1 : 2},
      {'country': 'CN', 'asn': 4837, 'limit': useMtr ? 1 : 2},
      {'country': 'CN', 'asn': 9808, 'limit': useMtr ? 1 : 2},
    ];
    final fallbackLocs = [
      {'country': 'CN', 'limit': useMtr ? 3 : 6},
    ];

    Map<String, dynamic> createResp;
    try {
      createResp = await _httpJson(
        'POST',
        '$_gpBase/measurements',
        token: token,
        body: {
          'type': useMtr ? 'mtr' : 'ping',
          'target': cand.ip,
          'locations': locs,
          'measurementOptions': {'packets': useMtr ? 3 : 4},
        },
      );
    } on _NoProbesException {
      createResp = await _httpJson(
        'POST',
        '$_gpBase/measurements',
        token: token,
        body: {
          'type': useMtr ? 'mtr' : 'ping',
          'target': cand.ip,
          'locations': fallbackLocs,
          'measurementOptions': {'packets': useMtr ? 3 : 4},
        },
      );
    }

    final id = createResp['id'] as String?;
    if (id == null || id.isEmpty) {
      throw Exception('未获取到测量 ID');
    }

    Map<String, dynamic> data = {};
    for (var i = 0; i < 25; i++) {
      if (_cancelled) break;
      await Future.delayed(const Duration(seconds: 1));
      data = await _httpJson('GET', '$_gpBase/measurements/$id', token: token);
      if (data['status'] != 'in-progress') break;
    }

    return _parseGlobalpingData(cand, localMs, data, useMtr);
  }

  IpScanResult _parseGlobalpingData(
    CandidateIp cand,
    double? localMs,
    Map<String, dynamic> data,
    bool useMtr,
  ) {
    final resultsList = (data['results'] as List<dynamic>? ?? []);
    final ctItems = <Map<String, dynamic>>[];
    final cuItems = <Map<String, dynamic>>[];
    final cmItems = <Map<String, dynamic>>[];

    for (final raw in resultsList) {
      final item = raw as Map<String, dynamic>;
      final probe = (item['probe'] as Map<String, dynamic>?) ?? {};
      final isp = _classifyIsp(probe['asn'] as int?, probe['network'] as String?);
      if (isp == 'CT') {
        ctItems.add(item);
      } else if (isp == 'CU') {
        cuItems.add(item);
      } else if (isp == 'CM') {
        cmItems.add(item);
      }
    }

    final ct = _extractIspMetric(ctItems, 'CT', useMtr);
    final cu = _extractIspMetric(cuItems, 'CU', useMtr);
    final cm = _extractIspMetric(cmItems, 'CM', useMtr);

    final validMetrics = [ct, cu, cm].where((m) => m.avg != null).toList();
    double score = 99999.0;
    if (validMetrics.isNotEmpty) {
      final meanRtt =
          validMetrics.map((m) => m.avg!).reduce((a, b) => a + b) / validMetrics.length;
      final meanLoss =
          validMetrics.map((m) => m.loss ?? 0.0).reduce((a, b) => a + b) /
              validMetrics.length;
      final missingPenalty = (3 - validMetrics.length) * 300.0;
      score = double.parse(
        (meanRtt + meanLoss * 15.0 + missingPenalty).toStringAsFixed(1),
      );
    }

    final premiumCount = (ct.premium ? 1 : 0) + (cu.premium ? 1 : 0) + (cm.premium ? 1 : 0);
    String grade;
    if (premiumCount >= 2 || (validMetrics.length == 3 && score < 120)) {
      grade = 'S级精品';
    } else if (premiumCount == 1 || (validMetrics.length >= 2 && score < 220)) {
      grade = 'A级优选';
    } else if (validMetrics.isNotEmpty && score < 500) {
      grade = 'B级可用';
    } else {
      grade = '超时/淘汰';
    }

    return IpScanResult(
      ip: cand.ip,
      port: cand.port,
      localMs: localMs,
      ctMs: ct.avg,
      ctLoss: ct.loss,
      ctRoute: ct.route,
      cuMs: cu.avg,
      cuLoss: cu.loss,
      cuRoute: cu.route,
      cmMs: cm.avg,
      cmLoss: cm.loss,
      cmRoute: cm.route,
      grade: grade,
      score: score,
      tag: cand.tag,
    );
  }

  _IspMetric _extractIspMetric(
    List<Map<String, dynamic>> items,
    String isp,
    bool useMtr,
  ) {
    if (items.isEmpty) {
      return const _IspMetric(avg: null, loss: null, route: '-', premium: false);
    }

    if (!useMtr) {
      final avgs = <double>[];
      final losses = <double>[];
      for (final item in items) {
        final stats = (item['result']?['stats'] as Map<String, dynamic>?) ?? {};
        final avg = (stats['avg'] as num?)?.toDouble();
        final loss = (stats['loss'] as num?)?.toDouble() ?? 100.0;
        if (avg != null) avgs.add(avg);
        losses.add(loss);
      }
      final avgRtt = avgs.isNotEmpty
          ? double.parse((avgs.reduce((a, b) => a + b) / avgs.length).toStringAsFixed(1))
          : null;
      final avgLoss =
          double.parse((losses.reduce((a, b) => a + b) / losses.length).toStringAsFixed(1));
      return _IspMetric(avg: avgRtt, loss: avgLoss, route: 'Ping', premium: false);
    }

    // MTR 路由分析
    final hops = (items.first['result']?['hops'] as List<dynamic>?) ?? [];
    final asns = <int>{};
    final ipsBuf = StringBuffer();
    double? lastRtt;
    double? lastLoss;

    for (final h in hops) {
      final hop = h as Map<String, dynamic>;
      final hopAsns = (hop['asn'] as List<dynamic>?) ?? [];
      for (final a in hopAsns) {
        if (a is int) asns.add(a);
      }
      final addr = hop['resolvedAddress'] as String?;
      if (addr != null) {
        ipsBuf.write('$addr ');
      }
      final st = hop['stats'] as Map<String, dynamic>?;
      final avg = (st?['avg'] as num?)?.toDouble();
      if (avg != null) {
        lastRtt = double.parse(avg.toStringAsFixed(1));
        lastLoss = (st?['loss'] as num?)?.toDouble() ?? 0.0;
      }
    }

    final ipsText = ipsBuf.toString();
    String route = '直连';
    bool premium = false;
    if (isp == 'CT') {
      if (asns.contains(4809) || ipsText.contains('59.43.')) {
        route = 'CN2';
        premium = true;
      } else if (asns.contains(4134) || ipsText.contains('202.97.')) {
        route = '163';
      }
    } else if (isp == 'CU') {
      if (asns.contains(9929) ||
          ipsText.contains('218.105.') ||
          ipsText.contains('210.51.')) {
        route = '9929';
        premium = true;
      } else if (asns.contains(4837)) {
        route = '4837';
      }
    } else {
      if (asns.contains(58807) || ipsText.contains('223.120.')) {
        route = 'CMIN2';
        premium = true;
      } else if (asns.contains(58453)) {
        route = 'CMI';
      }
    }

    return _IspMetric(avg: lastRtt, loss: lastLoss, route: route, premium: premium);
  }

  String _classifyIsp(int? asn, String? network) {
    final net = (network ?? '').toLowerCase();
    if (_ctAsns.contains(asn) || net.contains('telecom') || net.contains('chinanet')) {
      return 'CT';
    }
    if (_cuAsns.contains(asn) || net.contains('unicom')) {
      return 'CU';
    }
    if (_cmAsns.contains(asn) || net.contains('mobile')) {
      return 'CM';
    }
    return 'OTHER';
  }

  Future<Map<String, dynamic>> _httpJson(
    String method,
    String url, {
    String token = '',
    Map<String, dynamic>? body,
  }) async {
    final client = HttpClient()..connectionTimeout = const Duration(seconds: 15);
    try {
      final uri = Uri.parse(url);
      final req = await client.openUrl(method, uri);
      req.headers.set('Accept', 'application/json');
      req.headers.set('User-Agent', 'cf-3net-app/1.0');
      if (token.isNotEmpty) {
        req.headers.set('Authorization', 'Bearer $token');
      }
      if (body != null) {
        req.headers.set('Content-Type', 'application/json');
        req.write(jsonEncode(body));
      }
      final resp = await req.close().timeout(const Duration(seconds: 20));
      final text = await resp.transform(utf8.decoder).join();
      if (resp.statusCode == 429) {
        throw _RateLimitException();
      }
      if (resp.statusCode == 422 && text.contains('no_probes_found')) {
        throw _NoProbesException();
      }
      if (resp.statusCode < 200 || resp.statusCode >= 300) {
        throw Exception('HTTP ${resp.statusCode}: ${text.substring(0, min(120, text.length))}');
      }
      return jsonDecode(text) as Map<String, dynamic>;
    } finally {
      client.close(force: true);
    }
  }

  static String _net24Of(String ip) {
    final p = ip.split('.');
    return p.length == 4 ? '${p[0]}.${p[1]}.${p[2]}' : ip;
  }

  static String _fmt(double? ms, double? loss, String route) {
    if (ms == null) return '超时';
    final l = loss != null ? '/${loss.toStringAsFixed(0)}%' : '';
    final r = (route != '-' && route != 'Ping') ? '[$route]' : '';
    return '${ms.toStringAsFixed(0)}ms$l$r';
  }
}

class _IspMetric {
  final double? avg;
  final double? loss;
  final String route;
  final bool premium;

  const _IspMetric({
    required this.avg,
    required this.loss,
    required this.route,
    required this.premium,
  });
}

class _RateLimitException implements Exception {}

class _NoProbesException implements Exception {}

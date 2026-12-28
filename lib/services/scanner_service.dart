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
  final int localTopN; // 0 表示不限制，给多少测多少
  final int globalpingDelaySec;
  final bool enableMtrRoute;
  final bool verifyCfProxy;
  final String globalpingToken;
  final Set<String> targetIsps; // {'CT', 'CU', 'CM'} 子集
  final bool onlyOptimizedRoute; // 仅保留命中目标运营商优化线路(CN2/9929/CMIN2)的 IP

  const ScannerConfig({
    this.concurrency = 50,
    this.localTopN = 0,
    this.globalpingDelaySec = 3,
    this.enableMtrRoute = false,
    this.verifyCfProxy = true,
    this.globalpingToken = '',
    this.targetIsps = const {'CT', 'CU', 'CM'},
    this.onlyOptimizedRoute = false,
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
  bool _speedCancelled = false;

  void cancel() {
    _cancelled = true;
  }

  void cancelSpeedTest() {
    _speedCancelled = true;
  }

  /// 从自由文本 / CSV / CIDR 中提取候选 IP（不截断，给多少提取多少）
  static List<CandidateIp> parseCandidates(
    String rawText, {
    int samplePerCidr = 6,
  }) {
    final rng = Random();
    final ipRegex = RegExp(
      r'\b((?:\d{1,3}\.){3}\d{1,3})(?:/(\d{1,2}))?(?::(\d{2,5}))?\b',
    );
    final seen = <String>{};
    final out = <CandidateIp>[];

    for (final line in rawText.split(RegExp(r'\r?\n'))) {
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
    if (count >= totalHosts - 2) {
      for (var offset = 1; offset < totalHosts - 1; offset++) {
        final v = netStart + offset;
        result.add(
          '${(v >> 24) & 0xFF}.${(v >> 16) & 0xFF}.${(v >> 8) & 0xFF}.${v & 0xFF}',
        );
      }
      return result.toList();
    }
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

  /// 从用户输入解析 ASN 列表并实时拉取 BGP IPv4 前缀（通过免费 RIPEstat API）
  Future<List<CandidateIp>> fetchAsnCandidates({
    required String rawAsns,
    int maxNetsPerAsn = 8,
    int ipsPerNet = 16,
    int port = 443,
    required void Function(String log) onLog,
  }) async {
    _cancelled = false;
    final matches = RegExp(r'(?:AS)?(\d{1,10})', caseSensitive: false)
        .allMatches(rawAsns)
        .map((m) => m.group(1)!)
        .toSet()
        .toList();
    if (matches.isEmpty) return [];

    final rng = Random();
    final out = <CandidateIp>[];
    final seenIp = <String>{};

    for (final numStr in matches) {
      if (_cancelled) break;
      final asnLabel = 'AS$numStr';
      onLog('[ASN 挖掘] 正在拉取 $asnLabel 的 BGP IPv4 宣告前缀...');
      try {
        final data = await _httpJson(
          'GET',
          'https://stat.ripe.net/data/announced-prefixes/data.json?resource=$asnLabel',
        );
        final prefixes =
            (data['data']?['prefixes'] as List<dynamic>? ?? <dynamic>[]);
        final nets24 = <String>{};

        for (final item in prefixes) {
          final p = (item as Map<String, dynamic>)['prefix'] as String? ?? '';
          if (p.contains(':') || !p.contains('/')) continue;
          final parts = p.split('/');
          final mask = int.tryParse(parts[1]) ?? 32;
          if (mask < 14 || mask > 24) continue;
          final oct = parts[0].split('.').map(int.tryParse).toList();
          if (oct.length != 4 || oct.any((e) => e == null)) continue;
          final base24 = (oct[0]! << 16) | (oct[1]! << 8) | oct[2]!;
          final cnt = 1 << (24 - mask);
          final step = cnt > 32 ? (cnt ~/ 32) : 1;
          var taken = 0;
          for (var k = 0; k < cnt && taken < 32; k += step) {
            final v = base24 + k;
            final netStr =
                '${(v >> 16) & 0xFF}.${(v >> 8) & 0xFF}.${v & 0xFF}.0';
            nets24.add(netStr);
            taken++;
          }
        }

        if (nets24.isEmpty) {
          onLog('  -> $asnLabel 未查到可用 IPv4 前缀');
          continue;
        }

        final shuffled = nets24.toList()..shuffle(rng);
        final picked = shuffled.take(maxNetsPerAsn).toList();
        var asnIpCnt = 0;
        for (final netBase in picked) {
          final sampled = _sampleFromCidr(netBase, 24, ipsPerNet, rng);
          for (final ip in sampled) {
            if (seenIp.add(ip)) {
              out.add(CandidateIp(ip, port: port, tag: asnLabel));
              asnIpCnt++;
            }
          }
        }
        onLog(
          '  -> $asnLabel 共发现 ${nets24.length} 个 /24 段，抽取 ${picked.length} 段生成 $asnIpCnt 个候选 IP',
        );
      } catch (e) {
        onLog('  -> $asnLabel 拉取前缀失败: $e');
      }
    }
    return out;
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

    // 阶段 1：并发验证真实 Cloudflare 反代可用性（TLS + /cdn-cgi/trace，裸 IP 直连不走 DNS 免疫 FakeIP）
    final List<(CandidateIp, double?)> selected = [];
    final maxLimit = config.localTopN; // 0 表示不限制
    if (!config.verifyCfProxy) {
      onLog(
        maxLimit > 0
            ? '已关闭 CF 反代校验，选取前 $maxLimit 个直接进入三网实测...'
            : '已关闭 CF 反代校验：共 ${candidates.length} 个候选 IP 全部进入三网实测...',
      );
      for (final c in candidates) {
        selected.add((c, null));
        if (maxLimit > 0 && selected.length >= maxLimit) break;
      }
      onProgress(0.2);
    } else {
      onLog(
        '阶段 1/2：${config.concurrency} 并发验证 ${candidates.length} 个候选 IP 的 Cloudflare 反代真伪 (/cdn-cgi/trace)...',
      );
      final validHits = <(CandidateIp, double)>[];
      var done = 0;

      for (var i = 0; i < candidates.length; i += config.concurrency) {
        if (_cancelled) break;
        final batch = candidates.sublist(
          i,
          min(i + config.concurrency, candidates.length),
        );
        final checks = await Future.wait(
          batch.map((c) => _verifyCfProxy(c.ip, c.port)),
        );
        final batchHits = <String>[];
        for (var j = 0; j < batch.length; j++) {
          final hit = checks[j];
          if (hit != null) {
            final orig = batch[j];
            final mergedTag =
                orig.tag.isNotEmpty ? '${hit.$2}-${orig.tag}' : hit.$2;
            validHits.add((
              CandidateIp(orig.ip, port: orig.port, tag: mergedTag),
              hit.$1,
            ));
            if (batchHits.length < 2) {
              batchHits.add(
                '${orig.ip}:${orig.port}[${hit.$2} ${hit.$1.toStringAsFixed(0)}ms]',
              );
            }
          }
        }
        done += batch.length;
        onProgress(0.3 * (done / candidates.length));
        final sampleText = batchHits.isNotEmpty
            ? ' | 命中: ${batchHits.join(", ")}'
            : '';
        onLog(
          '[反代校验] $done/${candidates.length} | 有效活反代: ${validHits.length} 个$sampleText',
        );
      }

      validHits.sort((a, b) => a.$2.compareTo(b.$2));
      onLog(
        'CF 反代验证完成：有效活反代 ${validHits.length}/${candidates.length} 个（已自动剔除死端口/假反代）。',
      );

      for (final item in validHits) {
        selected.add((item.$1, item.$2));
        if (maxLimit > 0 && selected.length >= maxLimit) break;
      }
    }

    if (selected.isEmpty || _cancelled) {
      onLog(_cancelled ? '任务已手动停止。' : '未发现有效 Cloudflare 反代 IP（可关闭“CF 反代真伪校验”直接测三网）。');
      return [];
    }

    // 阶段 2：Globalping 远程指定运营商实测
    final effectiveIsps = config.targetIsps.isEmpty
        ? const {'CT', 'CU', 'CM'}
        : config.targetIsps;
    final useMtr = config.enableMtrRoute || config.onlyOptimizedRoute;
    final ispLabel = [
      if (effectiveIsps.contains('CT')) '电信',
      if (effectiveIsps.contains('CU')) '联通',
      if (effectiveIsps.contains('CM')) '移动',
    ].join('+');
    final modeName = useMtr ? 'MTR 路由识别' : 'Ping 延迟丢包';
    onLog(
      '阶段 2/2：启动 Globalping [$ispLabel] $modeName'
      '${config.onlyOptimizedRoute ? "（仅保留优化线路）" : ""}'
      '（共 ${selected.length} 个，间隔 ${config.globalpingDelaySec}s 防风控）...',
    );

    final results = <IpScanResult>[];
    for (var i = 0; i < selected.length; i++) {
      if (_cancelled) {
        onLog('任务已停止，保留已完成结果。');
        break;
      }
      final cand = selected[i].$1;
      final localMs = selected[i].$2;
      onLog('(${i + 1}/${selected.length}) 正在实测 ${cand.ip} [$ispLabel] ...');

      try {
        final res = await _testViaGlobalping(
          cand: cand,
          localMs: localMs,
          useMtr: useMtr,
          token: config.globalpingToken,
          targetIsps: effectiveIsps,
          onlyOptimizedRoute: config.onlyOptimizedRoute,
        );
        if (config.onlyOptimizedRoute && res.grade == '超时/淘汰') {
          onLog(
            '  -> ${res.ip} 未命中目标优化线路，已过滤 | '
            '电信:${_fmt(res.ctMs, res.ctLoss, res.ctRoute)} '
            '| 联通:${_fmt(res.cuMs, res.cuLoss, res.cuRoute)} '
            '| 移动:${_fmt(res.cmMs, res.cmLoss, res.cmRoute)}',
          );
        } else {
          results.add(res);
          onItemResult(res);
          onLog(
            '  -> ${res.ip} | 电信:${_fmt(res.ctMs, res.ctLoss, res.ctRoute)} '
            '| 联通:${_fmt(res.cuMs, res.cuLoss, res.cuRoute)} '
            '| 移动:${_fmt(res.cmMs, res.cmLoss, res.cmRoute)} [${res.grade}]',
          );
        }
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

  /// 裸 IP 直连 TLS + /cdn-cgi/trace 校验是否为真实活着的 Cloudflare 反代，并提取机房代码 colo
  Future<(double, String)?> _verifyCfProxy(String ip, int port) async {
    final sw = Stopwatch()..start();
    Socket? raw;
    SecureSocket? tls;
    try {
      raw = await Socket.connect(
        ip,
        port,
        timeout: const Duration(milliseconds: 2000),
      );
      tls = await SecureSocket.secure(
        raw,
        host: 'speed.cloudflare.com',
        onBadCertificate: (_) => true,
      ).timeout(const Duration(milliseconds: 2500));
      sw.stop();
      final rtt =
          double.parse((sw.elapsedMicroseconds / 1000.0).toStringAsFixed(1));

      tls.write(
        'GET /cdn-cgi/trace HTTP/1.1\r\n'
        'Host: speed.cloudflare.com\r\n'
        'User-Agent: cf-3net-app/1.2\r\n'
        'Connection: close\r\n\r\n',
      );
      await tls.flush();

      final chunks = <int>[];
      await for (final data in tls.timeout(const Duration(milliseconds: 2500))) {
        chunks.addAll(data);
        if (chunks.length > 2048) break;
      }
      final resp = utf8.decode(chunks, allowMalformed: true);
      final coloMatch = RegExp(r'colo=([A-Z]{3})').firstMatch(resp);
      if (coloMatch == null) return null;
      return (rtt, coloMatch.group(1)!);
    } catch (_) {
      return null;
    } finally {
      try {
        tls?.destroy();
      } catch (_) {}
      try {
        raw?.destroy();
      } catch (_) {}
    }
  }

  /// 裸 IP 直连本地下载测速（TLS + speed.cloudflare.com/__down，不走 DNS 免疫 FakeIP）
  /// 返回实测下载速度（MB/s），失败返回 0.0
  Future<double> testDownloadSpeed(
    String ip,
    int port, {
    int durationSec = 5,
    int maxBytes = 50 * 1024 * 1024,
  }) async {
    Socket? raw;
    SecureSocket? tls;
    try {
      raw = await Socket.connect(
        ip,
        port,
        timeout: const Duration(milliseconds: 3000),
      );
      tls = await SecureSocket.secure(
        raw,
        host: 'speed.cloudflare.com',
        onBadCertificate: (_) => true,
      ).timeout(const Duration(milliseconds: 4000));

      tls.write(
        'GET /__down?bytes=$maxBytes HTTP/1.1\r\n'
        'Host: speed.cloudflare.com\r\n'
        'User-Agent: cf-3net-app/1.3\r\n'
        'Connection: close\r\n\r\n',
      );
      await tls.flush();

      final headerBuf = <int>[];
      var headerParsed = false;
      var bodyBytes = 0;
      final sw = Stopwatch();
      final maxMs = durationSec * 1000;

      await for (final chunk
          in tls.timeout(const Duration(milliseconds: 4000))) {
        if (_speedCancelled) break;
        if (!headerParsed) {
          headerBuf.addAll(chunk);
          final sepIdx = _findHeaderEnd(headerBuf);
          if (sepIdx != -1) {
            final headerText = utf8.decode(
              headerBuf.sublist(0, sepIdx),
              allowMalformed: true,
            );
            final firstLine = headerText.split('\r\n').first;
            if (!firstLine.contains(' 200')) {
              return 0.0;
            }
            headerParsed = true;
            sw.start();
            bodyBytes += headerBuf.length - (sepIdx + 4);
            headerBuf.clear();
          } else if (headerBuf.length > 8192) {
            return 0.0;
          }
        } else {
          bodyBytes += chunk.length;
        }
        if (headerParsed && sw.elapsedMilliseconds >= maxMs) {
          break;
        }
      }

      if (!headerParsed || bodyBytes <= 0) return 0.0;
      sw.stop();
      final elapsedSec = sw.elapsedMilliseconds / 1000.0;
      if (elapsedSec <= 0.05) return 0.0;
      final mbps = (bodyBytes / (1024.0 * 1024.0)) / elapsedSec;
      return double.parse(mbps.toStringAsFixed(2));
    } catch (_) {
      return 0.0;
    } finally {
      try {
        tls?.destroy();
      } catch (_) {}
      try {
        raw?.destroy();
      } catch (_) {}
    }
  }

  /// 逐个执行本地单线程下载测速，避免并发抢占带宽导致结果失真
  Future<void> runDownloadSpeedTests({
    required List<IpScanResult> targets,
    int durationSec = 5,
    required void Function(double progress, String status) onProgress,
    required void Function(IpScanResult updated) onItemTested,
  }) async {
    _speedCancelled = false;
    final testable = targets.where((r) => r.grade != '超时/淘汰').toList();
    if (testable.isEmpty) {
      onProgress(1.0, '没有可测速的有效 IP');
      return;
    }

    for (var i = 0; i < testable.length; i++) {
      if (_speedCancelled) {
        onProgress(i / testable.length, '已手动停止下载测速（已完成 $i/${testable.length}）');
        return;
      }
      final item = testable[i];
      onProgress(
        i / testable.length,
        '正在本地下载测速 (${i + 1}/${testable.length})：${item.ip}:${item.port} ...',
      );
      final speed = await testDownloadSpeed(
        item.ip,
        item.port,
        durationSec: durationSec,
      );
      if (_speedCancelled) {
        onProgress(i / testable.length, '已手动停止下载测速（已完成 $i/${testable.length}）');
        return;
      }
      onItemTested(item.copyWith(downloadSpeedMBps: speed));
      onProgress(
        (i + 1) / testable.length,
        '(${i + 1}/${testable.length}) ${item.ip} -> ${speed.toStringAsFixed(2)} MB/s',
      );
    }
  }

  static int _findHeaderEnd(List<int> buf) {
    for (var i = 0; i <= buf.length - 4; i++) {
      if (buf[i] == 13 &&
          buf[i + 1] == 10 &&
          buf[i + 2] == 13 &&
          buf[i + 3] == 10) {
        return i;
      }
    }
    return -1;
  }

  Future<IpScanResult> _testViaGlobalping({
    required CandidateIp cand,
    required double? localMs,
    required bool useMtr,
    required String token,
    required Set<String> targetIsps,
    required bool onlyOptimizedRoute,
  }) async {
    final locs = <Map<String, dynamic>>[
      if (targetIsps.contains('CT'))
        {'country': 'CN', 'asn': 4134, 'limit': useMtr ? 1 : 2},
      if (targetIsps.contains('CU'))
        {'country': 'CN', 'asn': 4837, 'limit': useMtr ? 1 : 2},
      if (targetIsps.contains('CM'))
        {'country': 'CN', 'asn': 9808, 'limit': useMtr ? 1 : 2},
    ];
    final fallbackLocs = [
      {'country': 'CN', 'limit': useMtr ? max(2, targetIsps.length) : 6},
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

    return _parseGlobalpingData(
      cand,
      localMs,
      data,
      useMtr,
      targetIsps,
      onlyOptimizedRoute,
    );
  }

  IpScanResult _parseGlobalpingData(
    CandidateIp cand,
    double? localMs,
    Map<String, dynamic> data,
    bool useMtr,
    Set<String> targetIsps,
    bool onlyOptimizedRoute,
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

    final selectedMetrics = <_IspMetric>[
      if (targetIsps.contains('CT')) ct,
      if (targetIsps.contains('CU')) cu,
      if (targetIsps.contains('CM')) cm,
    ];
    final validMetrics = selectedMetrics.where((m) => m.avg != null).toList();
    final targetCount = selectedMetrics.length;

    double score = 99999.0;
    if (validMetrics.isNotEmpty) {
      final meanRtt =
          validMetrics.map((m) => m.avg!).reduce((a, b) => a + b) / validMetrics.length;
      final meanLoss =
          validMetrics.map((m) => m.loss ?? 0.0).reduce((a, b) => a + b) /
              validMetrics.length;
      final missingPenalty = (targetCount - validMetrics.length) * 300.0;
      score = double.parse(
        (meanRtt + meanLoss * 15.0 + missingPenalty).toStringAsFixed(1),
      );
    }

    final ctHit = targetIsps.contains('CT') && ct.premium;
    final cuHit = targetIsps.contains('CU') && cu.premium;
    final cmHit = targetIsps.contains('CM') && cm.premium;
    final premiumCount = (ctHit ? 1 : 0) + (cuHit ? 1 : 0) + (cmHit ? 1 : 0);

    String grade;
    if (onlyOptimizedRoute) {
      // 仅保留命中目标优化线路的 IP；若勾选了电信，优先要求电信命中 CN2
      final passed = targetIsps.contains('CT') ? ctHit : (premiumCount >= 1);
      if (!passed) {
        grade = '超时/淘汰';
      } else if (premiumCount >= 2 || (targetCount == 1 && premiumCount == 1)) {
        grade = 'S级精品';
      } else {
        grade = 'A级优选';
      }
    } else {
      if ((targetIsps.contains('CT') && ctHit && premiumCount >= 2) ||
          (!targetIsps.contains('CT') && premiumCount >= 1) ||
          (validMetrics.length == targetCount && score < 120)) {
        grade = 'S级精品';
      } else if (premiumCount >= 1 ||
          (validMetrics.length >= max(1, targetCount - 1) && score < 220)) {
        grade = 'A级优选';
      } else if (validMetrics.isNotEmpty && score < 500) {
        grade = 'B级可用';
      } else {
        grade = '超时/淘汰';
      }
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

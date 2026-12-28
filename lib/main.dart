import 'dart:convert';
import 'dart:io';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:path_provider/path_provider.dart';
import 'package:qr_flutter/qr_flutter.dart';
import 'package:shared_preferences/shared_preferences.dart';

import 'models/ip_result.dart';
import 'services/cf_worker_service.dart';
import 'services/scanner_service.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(const Cf3NetApp());
}

class Cf3NetApp extends StatelessWidget {
  const Cf3NetApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'CF-3Net 三网优选',
      debugShowCheckedModeBanner: false,
      themeMode: ThemeMode.system,
      theme: ThemeData(
        useMaterial3: true,
        colorSchemeSeed: const Color(0xFF0EA5E9),
        brightness: Brightness.light,
      ),
      darkTheme: ThemeData(
        useMaterial3: true,
        colorSchemeSeed: const Color(0xFF38BDF8),
        brightness: Brightness.dark,
      ),
      home: const HomeShell(),
    );
  }
}

class HomeShell extends StatefulWidget {
  const HomeShell({super.key});

  @override
  State<HomeShell> createState() => _HomeShellState();
}

class _HomeShellState extends State<HomeShell> {
  int _tabIndex = 0;

  // 扫描状态
  final _scanner = ScannerService();
  final _customInputCtrl = TextEditingController();
  final _asnInputCtrl = TextEditingController(text: 'AS906 AS139659');
  final _logScrollCtrl = ScrollController();
  final _logs = <String>[];
  final _results = <IpScanResult>[];
  String _presetMode = 'seeds';
  bool _scanning = false;
  double _progress = 0.0;

  // 指定 ASN 挖掘参数与目标运营商筛选
  int _asnNetsPerAsn = 8;
  int _asnIpsPerNet = 16;
  bool _targetCt = true;
  bool _targetCu = true;
  bool _targetCm = true;
  bool _onlyOptimizedRoute = false;

  static const List<(String, String)> _quickAsns = [
    ('AS906', 'DMIT'),
    ('AS139659', 'Lucidacloud'),
    ('AS209554', 'ISIF'),
    ('AS139341', 'ACE'),
    ('AS63888', 'DATAWING'),
    ('AS25820', 'BWH'),
    ('AS45102', '阿里云'),
    ('AS57695', 'Misaka'),
  ];

  // 本地下载测速状态
  double _minSpeedMBps = 5.0;
  bool _speedTesting = false;
  double _speedProgress = 0.0;
  String _speedStatus = '';

  // 防风控与扫描设置
  int _concurrency = 50;
  int _localTopN = 0; // 0 = 不限制，给多少测多少
  int _gpDelaySec = 3;
  bool _enableMtr = false;
  bool _verifyCfProxy = true;
  final _gpTokenCtrl = TextEditingController();

  // Cloudflare Workers & VLESS 设置
  final _cfAccountCtrl = TextEditingController();
  final _cfTokenCtrl = TextEditingController();
  final _cfWorkerNameCtrl = TextEditingController(text: 'cf3net-vless');
  final _cfCustomDomainCtrl = TextEditingController();
  final _cfProxyIpCtrl = TextEditingController();
  final _uuidCtrl = TextEditingController(text: CfWorkerService.generateUuidV4());
  String _deployedHost = '';
  bool _deploying = false;
  List<String> _vlessLinks = [];

  @override
  void initState() {
    super.initState();
    _loadPrefs();
  }

  @override
  void dispose() {
    _customInputCtrl.dispose();
    _asnInputCtrl.dispose();
    _logScrollCtrl.dispose();
    _gpTokenCtrl.dispose();
    _cfAccountCtrl.dispose();
    _cfTokenCtrl.dispose();
    _cfWorkerNameCtrl.dispose();
    _cfCustomDomainCtrl.dispose();
    _cfProxyIpCtrl.dispose();
    _uuidCtrl.dispose();
    super.dispose();
  }

  Future<void> _loadPrefs() async {
    final p = await SharedPreferences.getInstance();
    setState(() {
      _concurrency = p.getInt('concurrency') ?? 50;
      _localTopN = p.getInt('localTopN') ?? 0;
      _gpDelaySec = p.getInt('gpDelaySec') ?? 3;
      _enableMtr = p.getBool('enableMtr') ?? false;
      _verifyCfProxy = p.getBool('verifyCfProxy') ?? true;
      _minSpeedMBps = p.getDouble('minSpeedMBps') ?? 5.0;
      _asnInputCtrl.text = p.getString('asnInput') ?? 'AS906 AS139659';
      _asnNetsPerAsn = p.getInt('asnNetsPerAsn') ?? 8;
      _asnIpsPerNet = p.getInt('asnIpsPerNet') ?? 16;
      _targetCt = p.getBool('targetCt') ?? true;
      _targetCu = p.getBool('targetCu') ?? true;
      _targetCm = p.getBool('targetCm') ?? true;
      _onlyOptimizedRoute = p.getBool('onlyOptimizedRoute') ?? false;
      _gpTokenCtrl.text = p.getString('gpToken') ?? '';
      _cfAccountCtrl.text = p.getString('cfAccount') ?? '';
      _cfTokenCtrl.text = p.getString('cfToken') ?? '';
      _cfWorkerNameCtrl.text = p.getString('cfWorkerName') ?? 'cf3net-vless';
      _cfCustomDomainCtrl.text = p.getString('cfCustomDomain') ?? '';
      _cfProxyIpCtrl.text = p.getString('cfProxyIp') ?? '';
      _uuidCtrl.text = p.getString('vlessUuid') ?? CfWorkerService.generateUuidV4();
      _deployedHost = p.getString('deployedHost') ?? '';
    });
  }

  Future<void> _savePrefs() async {
    final p = await SharedPreferences.getInstance();
    await p.setInt('concurrency', _concurrency);
    await p.setInt('localTopN', _localTopN);
    await p.setInt('gpDelaySec', _gpDelaySec);
    await p.setBool('enableMtr', _enableMtr);
    await p.setBool('verifyCfProxy', _verifyCfProxy);
    await p.setDouble('minSpeedMBps', _minSpeedMBps);
    await p.setString('asnInput', _asnInputCtrl.text.trim());
    await p.setInt('asnNetsPerAsn', _asnNetsPerAsn);
    await p.setInt('asnIpsPerNet', _asnIpsPerNet);
    await p.setBool('targetCt', _targetCt);
    await p.setBool('targetCu', _targetCu);
    await p.setBool('targetCm', _targetCm);
    await p.setBool('onlyOptimizedRoute', _onlyOptimizedRoute);
    await p.setString('gpToken', _gpTokenCtrl.text.trim());
    await p.setString('cfAccount', _cfAccountCtrl.text.trim());
    await p.setString('cfToken', _cfTokenCtrl.text.trim());
    await p.setString('cfWorkerName', _cfWorkerNameCtrl.text.trim());
    await p.setString('cfCustomDomain', _cfCustomDomainCtrl.text.trim());
    await p.setString('cfProxyIp', _cfProxyIpCtrl.text.trim());
    await p.setString('vlessUuid', _uuidCtrl.text.trim());
    await p.setString('deployedHost', _deployedHost);
  }

  void _snack(String msg) {
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(content: Text(msg), behavior: SnackBarBehavior.floating),
    );
  }

  Future<void> _importFile() async {
    final res = await FilePicker.pickFiles(
      type: FileType.custom,
      allowedExtensions: ['txt', 'csv'],
    );
    if (res.isEmpty) return;
    final picked = res.first;
    final path = picked.path;
    if (path == null || path.isEmpty) return;
    final text = await File(path).readAsString();
    if (text.isEmpty) return;
    setState(() {
      _presetMode = 'custom';
      _customInputCtrl.text = text;
    });
    _snack('已导入文件：${picked.name}');
  }

  void _appendLog(String line) {
    if (!mounted) return;
    setState(() {
      _logs.add(line);
      if (_logs.length > 1000) {
        _logs.removeRange(0, _logs.length - 1000);
      }
    });
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (_logScrollCtrl.hasClients) {
        _logScrollCtrl.jumpTo(_logScrollCtrl.position.maxScrollExtent);
      }
    });
  }

  void _toggleQuickAsn(String asn) {
    final current = _asnInputCtrl.text
        .split(RegExp(r'[\s,;]+'))
        .where((e) => e.isNotEmpty)
        .toList();
    if (current.any((e) => e.toUpperCase() == asn.toUpperCase())) {
      current.removeWhere((e) => e.toUpperCase() == asn.toUpperCase());
    } else {
      current.add(asn);
    }
    setState(() => _asnInputCtrl.text = current.join(' '));
  }

  Future<void> _startScan() async {
    if (_scanning) return;
    if (!_targetCt && !_targetCu && !_targetCm) {
      _snack('请至少选择一个目标运营商（电信 / 联通 / 移动）');
      return;
    }
    await _savePrefs();

    setState(() {
      _scanning = true;
      _progress = 0.02;
      _speedProgress = 0.0;
      _speedStatus = '';
      _logs.clear();
      _results.clear();
    });

    List<CandidateIp> cands;
    if (_presetMode == 'custom') {
      cands = ScannerService.parseCandidates(_customInputCtrl.text);
      if (cands.isEmpty) {
        setState(() => _scanning = false);
        _snack('请先粘贴或导入包含 IP / CIDR 的内容');
        return;
      }
    } else if (_presetMode == 'asn') {
      cands = await _scanner.fetchAsnCandidates(
        rawAsns: _asnInputCtrl.text,
        maxNetsPerAsn: _asnNetsPerAsn,
        ipsPerNet: _asnIpsPerNet,
        onLog: _appendLog,
      );
      if (cands.isEmpty) {
        if (mounted) setState(() => _scanning = false);
        _snack('未从指定 ASN 拉取到有效 IPv4 候选，请检查 ASN 格式或网络');
        return;
      }
    } else {
      cands = ScannerService.buildPresetCandidates(_presetMode);
    }

    final targetIsps = <String>{
      if (_targetCt) 'CT',
      if (_targetCu) 'CU',
      if (_targetCm) 'CM',
    };

    final cfg = ScannerConfig(
      concurrency: _concurrency,
      localTopN: _localTopN,
      globalpingDelaySec: _gpDelaySec,
      enableMtrRoute: _enableMtr || _onlyOptimizedRoute,
      verifyCfProxy: _verifyCfProxy,
      globalpingToken: _gpTokenCtrl.text.trim(),
      targetIsps: targetIsps,
      onlyOptimizedRoute: _onlyOptimizedRoute,
    );

    final finalList = await _scanner.runFullScan(
      candidates: cands,
      config: cfg,
      onLog: _appendLog,
      onProgress: (p) {
        if (!mounted) return;
        setState(() => _progress = p);
      },
      onItemResult: (item) {
        if (!mounted) return;
        setState(() {
          _results.add(item);
          _results.sort((a, b) => a.score.compareTo(b.score));
        });
      },
    );

    if (!mounted) return;
    setState(() {
      _scanning = false;
      if (finalList.isNotEmpty) {
        _results
          ..clear()
          ..addAll(finalList);
      }
    });
    _refreshVlessLinks();
  }

  void _stopScan() {
    _scanner.cancel();
    _snack('正在停止当前扫描...');
  }

  List<IpScanResult> get _validResults =>
      _results.where((r) => r.grade != '超时/淘汰').toList();

  bool get _hasSpeedTested =>
      _results.any((r) => r.downloadSpeedMBps != null);

  List<IpScanResult> get _speedQualifiedResults => _validResults
      .where(
        (r) =>
            r.downloadSpeedMBps != null &&
            r.downloadSpeedMBps! >= _minSpeedMBps,
      )
      .toList();

  void _sortResults() {
    _results.sort((a, b) {
      final aSpeed = a.downloadSpeedMBps;
      final bSpeed = b.downloadSpeedMBps;
      final aPass = aSpeed != null && aSpeed >= _minSpeedMBps;
      final bPass = bSpeed != null && bSpeed >= _minSpeedMBps;
      if (aPass != bPass) return aPass ? -1 : 1;
      if (aSpeed != null && bSpeed != null) {
        final cmp = bSpeed.compareTo(aSpeed);
        if (cmp != 0) return cmp;
      } else if (aSpeed != null || bSpeed != null) {
        return aSpeed != null ? -1 : 1;
      }
      return a.score.compareTo(b.score);
    });
  }

  Future<void> _startSpeedTest() async {
    if (_speedTesting || _scanning) return;
    final targets = _validResults;
    if (targets.isEmpty) {
      _snack('当前没有可测速的有效 IP，请先在【三网扫描】运行一次');
      return;
    }
    await _savePrefs();
    setState(() {
      _speedTesting = true;
      _speedProgress = 0.0;
      _speedStatus = '准备开始本地下载测速（共 ${targets.length} 个有效 IP）...';
    });

    await _scanner.runDownloadSpeedTests(
      targets: targets,
      durationSec: 5,
      onProgress: (p, status) {
        if (!mounted) return;
        setState(() {
          _speedProgress = p;
          _speedStatus = status;
        });
      },
      onItemTested: (updated) {
        if (!mounted) return;
        setState(() {
          final idx = _results.indexWhere(
            (r) => r.ip == updated.ip && r.port == updated.port,
          );
          if (idx != -1) {
            _results[idx] = updated;
          }
          _sortResults();
        });
      },
    );

    if (!mounted) return;
    final passCount = _speedQualifiedResults.length;
    setState(() {
      _speedTesting = false;
      _speedStatus =
          '本地下载测速结束：达标 $passCount / ${targets.length} 个（标准 >= ${_minSpeedMBps.toStringAsFixed(0)} MB/s）';
    });
    _refreshVlessLinks();
  }

  void _stopSpeedTest() {
    _scanner.cancelSpeedTest();
    _snack('正在停止本地下载测速...');
  }

  Future<void> _exportTextFile({required bool csv}) async {
    final valid = _hasSpeedTested ? _speedQualifiedResults : _validResults;
    if (valid.isEmpty) {
      _snack(
        _hasSpeedTested
            ? '当前没有下载测速达标（>= ${_minSpeedMBps.toStringAsFixed(0)} MB/s）的 IP'
            : '当前没有可导出的有效三网优选 IP',
      );
      return;
    }
    final content = csv
        ? '${IpScanResult.csvHeader}\n${valid.map((e) => e.toCsvRow()).join('\n')}\n'
        : '${valid.map((e) => e.toLine()).join('\n')}\n';
    final fileName = csv ? 'ip-3net-best.csv' : 'ip-3net-best.txt';

    try {
      final bytes = Uint8List.fromList(utf8.encode(content));
      final savedUri = await FilePicker.saveFile(
        dialogTitle: '保存三网优选 IP 文件',
        fileName: fileName,
        bytes: bytes,
      );
      if (savedUri != null) {
        _snack('已导出到：$savedUri');
        return;
      }
      final dir = await getApplicationDocumentsDirectory();
      final fallbackPath = '${dir.path}${Platform.pathSeparator}$fileName';
      await File(fallbackPath).writeAsString(content);
      _snack('已导出到：$fallbackPath');
    } catch (e) {
      await Clipboard.setData(ClipboardData(text: content));
      _snack('写入文件失败，已自动复制到剪贴板 ($e)');
    }
  }

  Future<void> _deployWorker() async {
    if (_deploying) return;
    await _savePrefs();
    setState(() => _deploying = true);
    try {
      final svc = CfWorkerService();
      final res = await svc.deployVlessWorker(
        accountId: _cfAccountCtrl.text,
        apiToken: _cfTokenCtrl.text,
        workerName: _cfWorkerNameCtrl.text,
        uuid: _uuidCtrl.text,
        customDomain: _cfCustomDomainCtrl.text,
        proxyIp: _cfProxyIpCtrl.text,
      );
      setState(() {
        _deployedHost = res.workerHost;
      });
      await _savePrefs();
      _refreshVlessLinks();
      _snack(res.message);
    } catch (e) {
      _snack('部署失败：$e');
    } finally {
      if (mounted) setState(() => _deploying = false);
    }
  }

  void _refreshVlessLinks() {
    final host = _cfCustomDomainCtrl.text.trim().isNotEmpty
        ? _cfCustomDomainCtrl.text.trim()
        : _deployedHost;
    if (host.isEmpty) {
      setState(() => _vlessLinks = []);
      return;
    }
    final sourceIps = _speedQualifiedResults;
    setState(() {
      _vlessLinks = CfWorkerService.buildVlessLinks(
        workerHost: host,
        uuid: _uuidCtrl.text.trim(),
        ips: sourceIps,
      );
    });
  }

  void _showQrDialog(String title, String data) {
    showDialog<void>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(title, maxLines: 1, overflow: TextOverflow.ellipsis),
        content: SizedBox(
          width: 240,
          height: 240,
          child: Center(
            child: QrImageView(
              data: data,
              size: 220,
              backgroundColor: Colors.white,
            ),
          ),
        ),
        actions: [
          TextButton(
            onPressed: () {
              Clipboard.setData(ClipboardData(text: data));
              Navigator.pop(ctx);
              _snack('已复制节点链接');
            },
            child: const Text('复制链接'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(ctx),
            child: const Text('关闭'),
          ),
        ],
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final isWide = MediaQuery.of(context).size.width >= 800;
    final pages = [
      _buildScanPage(),
      _buildResultsPage(),
      _buildWorkerPage(),
      _buildSettingsPage(),
    ];

    const destinations = [
      (Icons.radar, '三网扫描'),
      (Icons.list_alt, '优选IP库'),
      (Icons.cloud_upload, 'CF节点'),
      (Icons.tune, '防风控设置'),
    ];

    if (isWide) {
      return Scaffold(
        body: Row(
          children: [
            NavigationRail(
              selectedIndex: _tabIndex,
              onDestinationSelected: (i) => setState(() => _tabIndex = i),
              labelType: NavigationRailLabelType.all,
              leading: const Padding(
                padding: EdgeInsets.symmetric(vertical: 16),
                child: Column(
                  children: [
                    Icon(Icons.bolt, size: 32, color: Color(0xFF0EA5E9)),
                    SizedBox(height: 4),
                    Text('CF-3Net', style: TextStyle(fontWeight: FontWeight.bold)),
                  ],
                ),
              ),
              destinations: destinations
                  .map(
                    (d) => NavigationRailDestination(
                      icon: Icon(d.$1),
                      label: Text(d.$2),
                    ),
                  )
                  .toList(),
            ),
            const VerticalDivider(width: 1),
            Expanded(child: pages[_tabIndex]),
          ],
        ),
      );
    }

    return Scaffold(
      appBar: AppBar(title: Text(destinations[_tabIndex].$2)),
      body: pages[_tabIndex],
      bottomNavigationBar: NavigationBar(
        selectedIndex: _tabIndex,
        onDestinationSelected: (i) => setState(() => _tabIndex = i),
        destinations: destinations
            .map((d) => NavigationDestination(icon: Icon(d.$1), label: d.$2))
            .toList(),
      ),
    );
  }

  // ==================== 页面 1：三网扫描 ====================
  Widget _buildScanPage() {
    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text(
                  '选择候选 IP 源',
                  style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold),
                ),
                const SizedBox(height: 12),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: [
                    ChoiceChip(
                      label: const Text('实测精品直连体检 (10个)'),
                      selected: _presetMode == 'seeds',
                      onSelected: (_) => setState(() => _presetMode = 'seeds'),
                    ),
                    ChoiceChip(
                      label: const Text('内置 S/A 级三网精品段 (18个/24)'),
                      selected: _presetMode == 'premium_cidr',
                      onSelected: (_) =>
                          setState(() => _presetMode = 'premium_cidr'),
                    ),
                    ChoiceChip(
                      label: const Text('Cloudflare 官方段抽样'),
                      selected: _presetMode == 'cloudflare_official',
                      onSelected: (_) =>
                          setState(() => _presetMode = 'cloudflare_official'),
                    ),
                    ChoiceChip(
                      label: const Text('指定 ASN 挖掘'),
                      selected: _presetMode == 'asn',
                      onSelected: (_) => setState(() => _presetMode = 'asn'),
                    ),
                    ChoiceChip(
                      label: const Text('自定义粘贴 / 导入文件'),
                      selected: _presetMode == 'custom',
                      onSelected: (_) => setState(() => _presetMode = 'custom'),
                    ),
                  ],
                ),
                if (_presetMode == 'asn') ...[
                  const SizedBox(height: 12),
                  TextField(
                    controller: _asnInputCtrl,
                    decoration: const InputDecoration(
                      border: OutlineInputBorder(),
                      labelText: '输入一个或多个 ASN（空格/逗号分隔，如 AS906 AS139659）',
                      hintText: 'AS906 AS139659 AS209554',
                    ),
                  ),
                  const SizedBox(height: 8),
                  Wrap(
                    spacing: 6,
                    runSpacing: 6,
                    children: _quickAsns.map((item) {
                      final active = _asnInputCtrl.text
                          .toUpperCase()
                          .contains(item.$1);
                      return ActionChip(
                        label: Text('${item.$1} ${item.$2}'),
                        avatar: active
                            ? const Icon(Icons.check, size: 16)
                            : const Icon(Icons.add, size: 16),
                        onPressed: () => _toggleQuickAsn(item.$1),
                      );
                    }).toList(),
                  ),
                  const SizedBox(height: 8),
                  Text('每个 ASN 抽取 /24 段数：$_asnNetsPerAsn 段'),
                  Slider(
                    value: _asnNetsPerAsn.clamp(1, 30).toDouble(),
                    min: 1,
                    max: 30,
                    divisions: 29,
                    onChanged: (v) =>
                        setState(() => _asnNetsPerAsn = v.round()),
                  ),
                  Text(
                    _asnIpsPerNet >= 254
                        ? '每个 /24 扫描 IP 数：254（全段精扫）'
                        : '每个 /24 抽样 IP 数：$_asnIpsPerNet 个',
                  ),
                  Slider(
                    value: _asnIpsPerNet.clamp(4, 254).toDouble(),
                    min: 4,
                    max: 254,
                    divisions: 25,
                    onChanged: (v) => setState(
                      () => _asnIpsPerNet = v >= 250 ? 254 : v.round(),
                    ),
                  ),
                ],
                if (_presetMode == 'custom') ...[
                  const SizedBox(height: 12),
                  TextField(
                    controller: _customInputCtrl,
                    maxLines: 4,
                    decoration: InputDecoration(
                      border: const OutlineInputBorder(),
                      hintText: '每行一个 IP、IP:端口 或 CIDR（如 43.168.16.0/24）',
                      suffixIcon: IconButton(
                        tooltip: '导入 TXT / CSV 文件',
                        icon: const Icon(Icons.upload_file),
                        onPressed: _importFile,
                      ),
                    ),
                  ),
                ],
                const SizedBox(height: 12),
                const Text(
                  '目标运营商筛选（按需勾选，单选省 2/3 配额）',
                  style: TextStyle(fontSize: 13, fontWeight: FontWeight.w600),
                ),
                const SizedBox(height: 6),
                Wrap(
                  spacing: 8,
                  runSpacing: 6,
                  children: [
                    FilterChip(
                      label: const Text('电信 (CT / CN2)'),
                      selected: _targetCt,
                      onSelected: (v) {
                        if (!v && !_targetCu && !_targetCm) return;
                        setState(() => _targetCt = v);
                      },
                    ),
                    FilterChip(
                      label: const Text('联通 (CU / 9929)'),
                      selected: _targetCu,
                      onSelected: (v) {
                        if (!v && !_targetCt && !_targetCm) return;
                        setState(() => _targetCu = v);
                      },
                    ),
                    FilterChip(
                      label: const Text('移动 (CM / CMIN2)'),
                      selected: _targetCm,
                      onSelected: (v) {
                        if (!v && !_targetCt && !_targetCu) return;
                        setState(() => _targetCm = v);
                      },
                    ),
                  ],
                ),
                const SizedBox(height: 8),
                Wrap(
                  spacing: 16,
                  runSpacing: 4,
                  children: [
                    Row(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        Switch(
                          value: _enableMtr || _onlyOptimizedRoute,
                          onChanged: _onlyOptimizedRoute
                              ? null
                              : (v) => setState(() => _enableMtr = v),
                        ),
                        const Text('MTR 路由识别 (CN2/9929/CMIN2)'),
                      ],
                    ),
                    Row(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        Switch(
                          value: _onlyOptimizedRoute,
                          onChanged: (v) => setState(() {
                            _onlyOptimizedRoute = v;
                            if (v) _enableMtr = true;
                          }),
                        ),
                        const Text('仅保留优化线路 (勾选电信时优先 CN2)'),
                      ],
                    ),
                    Row(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        Switch(
                          value: _verifyCfProxy,
                          onChanged: (v) => setState(() => _verifyCfProxy = v),
                        ),
                        const Text('CF 反代真伪校验 (过滤死端口/假反代)'),
                      ],
                    ),
                  ],
                ),
                const SizedBox(height: 12),
                Row(
                  children: [
                    FilledButton.icon(
                      onPressed: _scanning ? null : _startScan,
                      icon: const Icon(Icons.play_arrow),
                      label: Text(_scanning ? '三网实测中...' : '开始三网优选'),
                    ),
                    const SizedBox(width: 12),
                    if (_scanning)
                      OutlinedButton.icon(
                        onPressed: _stopScan,
                        icon: const Icon(Icons.stop),
                        label: const Text('停止'),
                      ),
                  ],
                ),
                if (_scanning || _progress > 0) ...[
                  const SizedBox(height: 12),
                  LinearProgressIndicator(value: _progress),
                ],
              ],
            ),
          ),
        ),
        const SizedBox(height: 12),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(14),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  '运行日志 (${_logs.length})',
                  style: const TextStyle(fontWeight: FontWeight.bold),
                ),
                const SizedBox(height: 8),
                Container(
                  height: 260,
                  width: double.infinity,
                  padding: const EdgeInsets.all(10),
                  decoration: BoxDecoration(
                    color: Theme.of(context).colorScheme.surfaceContainerHighest,
                    borderRadius: BorderRadius.circular(8),
                  ),
                  child: ListView.builder(
                    controller: _logScrollCtrl,
                    itemCount: _logs.length,
                    itemBuilder: (_, i) => Text(
                      _logs[i],
                      style: const TextStyle(
                        fontFamily: 'monospace',
                        fontSize: 12,
                      ),
                    ),
                  ),
                ),
              ],
            ),
          ),
        ),
      ],
    );
  }

  // ==================== 页面 2：优选 IP 库 & 本地下载测速 ====================
  Widget _buildResultsPage() {
    final valid = _validResults;
    final qualified = _speedQualifiedResults;
    final exportSource = _hasSpeedTested ? qualified : valid;
    return Column(
      children: [
        Padding(
          padding: const EdgeInsets.fromLTRB(12, 12, 12, 6),
          child: Wrap(
            spacing: 8,
            runSpacing: 8,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: [
              Text(
                _hasSpeedTested
                    ? '有效 IP：${valid.length} | 下载达标：${qualified.length}'
                    : '有效三网优选 IP：${valid.length} / ${_results.length}',
                style: const TextStyle(fontWeight: FontWeight.bold),
              ),
              FilledButton.icon(
                onPressed: () => _exportTextFile(csv: false),
                icon: const Icon(Icons.description),
                label: Text(_hasSpeedTested ? '导出达标 TXT' : '导出 TXT'),
              ),
              OutlinedButton.icon(
                onPressed: () => _exportTextFile(csv: true),
                icon: const Icon(Icons.table_chart),
                label: Text(_hasSpeedTested ? '导出达标 CSV' : '导出 CSV'),
              ),
              OutlinedButton.icon(
                onPressed: exportSource.isEmpty
                    ? null
                    : () {
                        Clipboard.setData(
                          ClipboardData(
                            text: exportSource.map((e) => e.toLine()).join('\n'),
                          ),
                        );
                        _snack('已复制 ${exportSource.length} 条优选 IP');
                      },
                icon: const Icon(Icons.copy),
                label: Text(_hasSpeedTested ? '复制达标 IP' : '复制全部'),
              ),
            ],
          ),
        ),
        // 本地下载测速控制面板
        Padding(
          padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 4),
          child: Card(
            child: Padding(
              padding: const EdgeInsets.all(12),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Row(
                    children: [
                      const Icon(Icons.speed, size: 18),
                      const SizedBox(width: 6),
                      Text(
                        '本地下载测速（达标阈值：>= ${_minSpeedMBps.toStringAsFixed(0)} MB/s）',
                        style: const TextStyle(fontWeight: FontWeight.bold),
                      ),
                    ],
                  ),
                  Slider(
                    value: _minSpeedMBps.clamp(1.0, 50.0),
                    min: 1.0,
                    max: 50.0,
                    divisions: 49,
                    label: '${_minSpeedMBps.toStringAsFixed(0)} MB/s',
                    onChanged: _speedTesting
                        ? null
                        : (v) {
                            setState(() {
                              _minSpeedMBps = v.roundToDouble();
                              _sortResults();
                            });
                            _refreshVlessLinks();
                          },
                  ),
                  Wrap(
                    spacing: 8,
                    runSpacing: 8,
                    children: [
                      FilledButton.icon(
                        onPressed: (_speedTesting || _scanning || valid.isEmpty)
                            ? null
                            : _startSpeedTest,
                        icon: const Icon(Icons.download),
                        label: Text(_speedTesting ? '下载测速中...' : '开始本地下载测速'),
                      ),
                      if (_speedTesting)
                        OutlinedButton.icon(
                          onPressed: _stopSpeedTest,
                          icon: const Icon(Icons.stop),
                          label: const Text('停止测速'),
                        ),
                      FilledButton.tonalIcon(
                        onPressed: qualified.isEmpty
                            ? null
                            : () {
                                _refreshVlessLinks();
                                setState(() => _tabIndex = 2);
                              },
                        icon: const Icon(Icons.cloud_done),
                        label: Text('用达标 IP 生成 CF 节点 (${qualified.length})'),
                      ),
                    ],
                  ),
                  if (_speedTesting || _speedStatus.isNotEmpty) ...[
                    const SizedBox(height: 8),
                    if (_speedTesting)
                      LinearProgressIndicator(value: _speedProgress),
                    if (_speedStatus.isNotEmpty)
                      Padding(
                        padding: const EdgeInsets.only(top: 4),
                        child: Text(
                          _speedStatus,
                          style: const TextStyle(fontSize: 12),
                        ),
                      ),
                  ],
                ],
              ),
            ),
          ),
        ),
        const Divider(height: 1),
        Expanded(
          child: _results.isEmpty
              ? const Center(child: Text('暂无测速结果，请先在【三网扫描】运行一次'))
              : ListView.separated(
                  padding: const EdgeInsets.all(12),
                  itemCount: _results.length,
                  separatorBuilder: (ctx, idx) => const SizedBox(height: 8),
                  itemBuilder: (_, i) {
                    final r = _results[i];
                    final isS = r.grade.startsWith('S');
                    final isA = r.grade.startsWith('A');
                    final badgeColor = isS
                        ? Colors.green
                        : isA
                            ? Colors.blue
                            : Colors.grey;
                    final speed = r.downloadSpeedMBps;
                    final speedPassed =
                        speed != null && speed >= _minSpeedMBps;
                    return Card(
                      child: ListTile(
                        leading: CircleAvatar(
                          backgroundColor: badgeColor.withAlpha(38),
                          child: Text(
                            r.grade.substring(0, 1),
                            style: TextStyle(
                              color: badgeColor,
                              fontWeight: FontWeight.bold,
                            ),
                          ),
                        ),
                        title: Wrap(
                          spacing: 8,
                          crossAxisAlignment: WrapCrossAlignment.center,
                          children: [
                            Text(
                              '${r.ip}:${r.port}  ${r.tag}',
                              style:
                                  const TextStyle(fontWeight: FontWeight.w600),
                            ),
                            if (speed != null)
                              Container(
                                padding: const EdgeInsets.symmetric(
                                  horizontal: 6,
                                  vertical: 2,
                                ),
                                decoration: BoxDecoration(
                                  color: (speedPassed
                                          ? Colors.green
                                          : Colors.orange)
                                      .withAlpha(36),
                                  borderRadius: BorderRadius.circular(6),
                                ),
                                child: Text(
                                  speedPassed
                                      ? '${speed.toStringAsFixed(1)} MB/s 达标'
                                      : '${speed.toStringAsFixed(1)} MB/s 未达标',
                                  style: TextStyle(
                                    fontSize: 11,
                                    fontWeight: FontWeight.bold,
                                    color: speedPassed
                                        ? Colors.green
                                        : Colors.orange,
                                  ),
                                ),
                              ),
                          ],
                        ),
                        subtitle: Text(
                          '电信: ${_cell(r.ctMs, r.ctLoss, r.ctRoute)}  |  '
                          '联通: ${_cell(r.cuMs, r.cuLoss, r.cuRoute)}  |  '
                          '移动: ${_cell(r.cmMs, r.cmLoss, r.cmRoute)}',
                        ),
                        trailing: IconButton(
                          icon: const Icon(Icons.copy),
                          onPressed: () {
                            Clipboard.setData(ClipboardData(text: r.ip));
                            _snack('已复制 ${r.ip}');
                          },
                        ),
                      ),
                    );
                  },
                ),
        ),
      ],
    );
  }

  String _cell(double? ms, double? loss, String route) {
    if (ms == null) return '超时';
    final l = loss != null ? '/${loss.toStringAsFixed(0)}%' : '';
    final rt = (route != '-' && route != 'Ping') ? '($route)' : '';
    return '${ms.toStringAsFixed(0)}ms$l$rt';
  }

  // ==================== 页面 3：CF Workers 一键生成 VLESS 节点 ====================
  Widget _buildWorkerPage() {
    final qualifiedCount = _speedQualifiedResults.length;
    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text(
                  'Cloudflare Workers 一键部署 VLESS（可选）',
                  style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold),
                ),
                const SizedBox(height: 6),
                Text(
                  '仅使用【优选IP库】本地下载测速达标（>= ${_minSpeedMBps.toStringAsFixed(0)} MB/s）的 IP 生成节点；当前达标：$qualifiedCount 个。',
                  style: const TextStyle(fontSize: 12),
                ),
                if (qualifiedCount == 0) ...[
                  const SizedBox(height: 8),
                  OutlinedButton.icon(
                    onPressed: () => setState(() => _tabIndex = 1),
                    icon: const Icon(Icons.speed),
                    label: const Text('前往【优选IP库】进行本地下载测速'),
                  ),
                ],
                const SizedBox(height: 12),
                TextField(
                  controller: _cfAccountCtrl,
                  decoration: const InputDecoration(
                    labelText: 'Cloudflare Account ID',
                    border: OutlineInputBorder(),
                  ),
                ),
                const SizedBox(height: 10),
                TextField(
                  controller: _cfTokenCtrl,
                  obscureText: true,
                  decoration: const InputDecoration(
                    labelText: 'Cloudflare API Token (需 Workers 脚本编辑权限)',
                    border: OutlineInputBorder(),
                  ),
                ),
                const SizedBox(height: 10),
                Row(
                  children: [
                    Expanded(
                      child: TextField(
                        controller: _cfWorkerNameCtrl,
                        decoration: const InputDecoration(
                          labelText: 'Worker 名称',
                          border: OutlineInputBorder(),
                        ),
                      ),
                    ),
                    const SizedBox(width: 10),
                    Expanded(
                      child: TextField(
                        controller: _cfCustomDomainCtrl,
                        decoration: const InputDecoration(
                          labelText: '自定义域名 (选填，推荐)',
                          border: OutlineInputBorder(),
                        ),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 10),
                Row(
                  children: [
                    Expanded(
                      child: TextField(
                        controller: _uuidCtrl,
                        decoration: const InputDecoration(
                          labelText: 'VLESS UUID',
                          border: OutlineInputBorder(),
                        ),
                      ),
                    ),
                    const SizedBox(width: 8),
                    IconButton(
                      tooltip: '重新生成 UUID',
                      icon: const Icon(Icons.refresh),
                      onPressed: () => setState(
                        () => _uuidCtrl.text = CfWorkerService.generateUuidV4(),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 10),
                TextField(
                  controller: _cfProxyIpCtrl,
                  decoration: const InputDecoration(
                    labelText: '回退 ProxyIP (选填，如 43.168.16.67:443)',
                    border: OutlineInputBorder(),
                  ),
                ),
                const SizedBox(height: 14),
                Wrap(
                  spacing: 10,
                  runSpacing: 8,
                  children: [
                    FilledButton.icon(
                      onPressed: _deploying ? null : _deployWorker,
                      icon: const Icon(Icons.rocket_launch),
                      label: Text(_deploying ? '部署中...' : '一键部署 Worker'),
                    ),
                    OutlinedButton.icon(
                      onPressed: () {
                        if (_speedQualifiedResults.isEmpty) {
                          _snack(
                            '暂无下载测速达标（>= ${_minSpeedMBps.toStringAsFixed(0)} MB/s）的 IP，请先在【优选IP库】完成本地下载测速',
                          );
                          return;
                        }
                        _refreshVlessLinks();
                        if (_vlessLinks.isEmpty) {
                          _snack('请先填写自定义域名或先部署 Worker');
                        } else {
                          _snack('已使用 ${_vlessLinks.length} 个测速达标 IP 生成 VLESS 节点');
                        }
                      },
                      icon: const Icon(Icons.auto_fix_high),
                      label: const Text('生成达标 VLESS 节点'),
                    ),
                    if (_vlessLinks.isNotEmpty) ...[
                      OutlinedButton.icon(
                        onPressed: () {
                          Clipboard.setData(
                            ClipboardData(text: _vlessLinks.join('\n')),
                          );
                          _snack('已复制全部 ${_vlessLinks.length} 条 VLESS 节点');
                        },
                        icon: const Icon(Icons.copy_all),
                        label: const Text('复制全部节点'),
                      ),
                      OutlinedButton.icon(
                        onPressed: () {
                          final b64 = CfWorkerService.buildBase64Sub(_vlessLinks);
                          Clipboard.setData(ClipboardData(text: b64));
                          _snack('已复制 Base64 订阅内容');
                        },
                        icon: const Icon(Icons.code),
                        label: const Text('复制 Base64 订阅'),
                      ),
                    ],
                  ],
                ),
                if (_deployedHost.isNotEmpty) ...[
                  const SizedBox(height: 8),
                  Text('当前 Worker 入口：$_deployedHost'),
                ],
              ],
            ),
          ),
        ),
        if (_vlessLinks.isNotEmpty) ...[
          const SizedBox(height: 12),
          ...List.generate(_vlessLinks.length, (i) {
            final link = _vlessLinks[i];
            final title = Uri.decodeComponent(link.split('#').last);
            return Card(
              child: ListTile(
                title: Text(title),
                subtitle: Text(
                  link,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(fontSize: 11),
                ),
                trailing: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    IconButton(
                      icon: const Icon(Icons.qr_code),
                      onPressed: () => _showQrDialog(title, link),
                    ),
                    IconButton(
                      icon: const Icon(Icons.copy),
                      onPressed: () {
                        Clipboard.setData(ClipboardData(text: link));
                        _snack('已复制 $title');
                      },
                    ),
                  ],
                ),
              ),
            );
          }),
        ],
      ],
    );
  }

  // ==================== 页面 4：防风控与全局设置 ====================
  Widget _buildSettingsPage() {
    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text(
                  '防风控与探测参数',
                  style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold),
                ),
                const SizedBox(height: 12),
                Text('并发测速与反代校验线程数：$_concurrency'),
                Slider(
                  value: _concurrency.clamp(10, 100).toDouble(),
                  min: 10,
                  max: 100,
                  divisions: 9,
                  onChanged: (v) => setState(() => _concurrency = v.round()),
                ),
                Text(
                  _localTopN == 0
                      ? '每轮测三网数量上限：不限制（给多少测多少）'
                      : '每轮测三网数量上限：$_localTopN 个',
                ),
                Slider(
                  value: _localTopN.clamp(0, 200).toDouble(),
                  min: 0,
                  max: 200,
                  divisions: 40,
                  onChanged: (v) => setState(() => _localTopN = v.round()),
                ),
                Text('Globalping 每次请求间隔：$_gpDelaySec 秒（防 429 限流）'),
                Slider(
                  value: _gpDelaySec.toDouble(),
                  min: 1,
                  max: 10,
                  divisions: 9,
                  onChanged: (v) => setState(() => _gpDelaySec = v.round()),
                ),
                const SizedBox(height: 10),
                TextField(
                  controller: _gpTokenCtrl,
                  obscureText: true,
                  decoration: const InputDecoration(
                    labelText: 'Globalping Token（选填，免费注册可翻倍额度）',
                    border: OutlineInputBorder(),
                  ),
                ),
                const SizedBox(height: 14),
                FilledButton.icon(
                  onPressed: () async {
                    await _savePrefs();
                    _snack('设置已保存到本地');
                  },
                  icon: const Icon(Icons.save),
                  label: const Text('保存设置'),
                ),
              ],
            ),
          ),
        ),
      ],
    );
  }
}

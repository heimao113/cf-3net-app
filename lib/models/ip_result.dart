class IpScanResult {
  final String ip;
  final int port;
  final double? localMs;
  final double? ctMs;
  final double? ctLoss;
  final String ctRoute;
  final double? cuMs;
  final double? cuLoss;
  final String cuRoute;
  final double? cmMs;
  final double? cmLoss;
  final String cmRoute;
  final String grade;
  final double score;
  final String tag;
  final double? downloadSpeedMBps;

  const IpScanResult({
    required this.ip,
    this.port = 443,
    this.localMs,
    this.ctMs,
    this.ctLoss,
    this.ctRoute = '-',
    this.cuMs,
    this.cuLoss,
    this.cuRoute = '-',
    this.cmMs,
    this.cmLoss,
    this.cmRoute = '-',
    this.grade = '待评',
    this.score = 99999.0,
    this.tag = '',
    this.downloadSpeedMBps,
  });

  IpScanResult copyWith({
    double? downloadSpeedMBps,
    bool clearSpeed = false,
  }) {
    return IpScanResult(
      ip: ip,
      port: port,
      localMs: localMs,
      ctMs: ctMs,
      ctLoss: ctLoss,
      ctRoute: ctRoute,
      cuMs: cuMs,
      cuLoss: cuLoss,
      cuRoute: cuRoute,
      cmMs: cmMs,
      cmLoss: cmLoss,
      cmRoute: cmRoute,
      grade: grade,
      score: score,
      tag: tag,
      downloadSpeedMBps:
          clearSpeed ? null : (downloadSpeedMBps ?? this.downloadSpeedMBps),
    );
  }

  String toLine() {
    final baseRemark = tag.isNotEmpty ? tag : grade;
    final speedPart = (downloadSpeedMBps != null && downloadSpeedMBps! > 0)
        ? '-${downloadSpeedMBps!.toStringAsFixed(1)}MB/s'
        : '';
    return '$ip:$port#$baseRemark$speedPart';
  }

  String toCsvRow() {
    return '$ip,$port,${localMs?.toStringAsFixed(1) ?? ''},'
        '${ctMs?.toStringAsFixed(1) ?? ''},${ctLoss?.toStringAsFixed(1) ?? ''},$ctRoute,'
        '${cuMs?.toStringAsFixed(1) ?? ''},${cuLoss?.toStringAsFixed(1) ?? ''},$cuRoute,'
        '${cmMs?.toStringAsFixed(1) ?? ''},${cmLoss?.toStringAsFixed(1) ?? ''},$cmRoute,'
        '$grade,${score.toStringAsFixed(1)},${downloadSpeedMBps?.toStringAsFixed(2) ?? ''},$tag';
  }

  static const String csvHeader =
      'IP,端口,本地TCPms,电信ms,电信丢包%,电信线路,联通ms,联通丢包%,联通线路,移动ms,移动丢包%,移动线路,评级,综合分,下载速度MB/s,备注';
}

class BuiltinCidrs {
  /// 经三网 Traceroute 实测验证的 S/A 级精品网段
  static const List<Map<String, String>> premium3Net = [
    {'cidr': '43.168.16.0/24', 'tag': 'HK-ACE-S级CN2+CMIN2'},
    {'cidr': '152.175.9.0/24', 'tag': 'HK-ISIF-S级CN2+CMIN2'},
    {'cidr': '8.222.70.0/24', 'tag': 'SG-阿里云-S级三网满血'},
    {'cidr': '103.117.100.0/24', 'tag': 'HK-DMIT-S级CN2+CMIN2'},
    {'cidr': '45.94.68.0/24', 'tag': 'KR-MOACK-S级CN2+CMIN2'},
    {'cidr': '154.17.2.0/24', 'tag': 'US-DMIT-S级三网满血'},
    {'cidr': '162.244.241.0/24', 'tag': 'US-BWH-DC6-S级三网满血'},
    {'cidr': '93.179.124.0/24', 'tag': 'HK-BWH-S级CN2+CMIN2'},
    {'cidr': '154.17.226.0/24', 'tag': 'US-DMIT-EB-S级CN2+9929'},
    {'cidr': '64.186.226.0/24', 'tag': 'US-DMIT-S级CN2+9929'},
    {'cidr': '43.231.197.0/24', 'tag': 'HK-DATAWING-A级CN2'},
    {'cidr': '152.175.4.0/24', 'tag': 'HK-ISIF-A级CN2'},
    {'cidr': '104.251.234.0/24', 'tag': 'HK-ISIF-A级CMIN2'},
    {'cidr': '8.218.102.0/24', 'tag': 'HK-阿里云-A级低延迟'},
    {'cidr': '47.80.23.0/24', 'tag': 'KR-阿里云-A级低延迟'},
    {'cidr': '65.49.131.0/24', 'tag': 'US-BWH-DC9-S级CN2+CMIN2'},
    {'cidr': '38.34.13.0/24', 'tag': 'US-S级9929+CMIN2'},
    {'cidr': '154.17.29.0/24', 'tag': 'US-DMIT-Pro-S级CN2+9929'},
  ];

  /// Cloudflare 官方常用优质段
  static const List<String> cloudflareOfficial = [
    '104.16.0.0/13',
    '104.24.0.0/14',
    '172.64.0.0/13',
    '162.158.0.0/15',
    '188.114.96.0/20',
    '198.41.128.0/17',
    '141.101.64.0/18',
    '108.162.192.0/18',
  ];

  /// 已验证的精品示例直连 IP（用于快速体检模式）
  static const List<Map<String, String>> verifiedSeeds = [
    {'ip': '43.168.16.67', 'tag': 'HK-ACE-CN2+CMIN2'},
    {'ip': '43.231.197.34', 'tag': 'HK-DATAWING-CN2'},
    {'ip': '8.222.70.238', 'tag': 'SG-阿里云-三网满血'},
    {'ip': '47.80.23.19', 'tag': 'KR-阿里云-直连'},
    {'ip': '104.251.234.19', 'tag': 'HK-ISIF-CMIN2'},
    {'ip': '104.251.234.41', 'tag': 'HK-ISIF-CMIN2'},
    {'ip': '104.251.234.70', 'tag': 'HK-ISIF-CMIN2'},
    {'ip': '152.175.9.55', 'tag': 'HK-ISIF-CN2+CMIN2'},
    {'ip': '64.186.226.3', 'tag': 'US-DMIT-CN2+9929'},
    {'ip': '45.94.68.250', 'tag': 'KR-MOACK-CN2+CMIN2'},
  ];
}

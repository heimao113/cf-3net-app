import 'dart:convert';
import 'dart:io';
import 'dart:math';

import '../models/ip_result.dart';

class WorkerDeployResult {
  final String workerHost;
  final String uuid;
  final String message;

  const WorkerDeployResult({
    required this.workerHost,
    required this.uuid,
    required this.message,
  });
}

class CfWorkerService {
  static const String _cfApi = 'https://api.cloudflare.com/client/v4';

  /// 生成随机 UUID v4（纯 Dart，无需外部库）
  static String generateUuidV4() {
    final rng = Random.secure();
    final bytes = List<int>.generate(16, (_) => rng.nextInt(256));
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    String hex(int b) => b.toRadixString(16).padLeft(2, '0');
    final h = bytes.map(hex).join();
    return '${h.substring(0, 8)}-${h.substring(8, 12)}-${h.substring(12, 16)}-${h.substring(16, 20)}-${h.substring(20)}';
  }

  /// 通过 Cloudflare API 一键部署精简 VLESS-over-WS Worker
  Future<WorkerDeployResult> deployVlessWorker({
    required String accountId,
    required String apiToken,
    required String workerName,
    required String uuid,
    String customDomain = '',
    String proxyIp = '',
  }) async {
    final cleanAccount = accountId.trim();
    final cleanToken = apiToken.trim();
    final cleanName = workerName.trim().toLowerCase();
    final cleanUuid = uuid.trim().toLowerCase();

    if (cleanAccount.isEmpty || cleanToken.isEmpty || cleanName.isEmpty) {
      throw Exception('请先填写 Cloudflare Account ID、API Token 和 Worker 名称');
    }

    // 1. 生成 Worker JS 源码（标准 ES Module + cloudflare:sockets）
    final scriptSource = _buildWorkerScript(cleanUuid, proxyIp.trim());

    // 2. 通过 multipart/form-data 上传 ES Module Worker
    final boundary = '----Cf3NetBoundary${DateTime.now().millisecondsSinceEpoch}';
    final metadata = jsonEncode({
      'main_module': 'worker.js',
      'compatibility_date': '2024-09-23',
    });

    final bodyBuf = StringBuffer()
      ..write('--$boundary\r\n')
      ..write('Content-Disposition: form-data; name="metadata"\r\n')
      ..write('Content-Type: application/json\r\n\r\n')
      ..write('$metadata\r\n')
      ..write('--$boundary\r\n')
      ..write(
          'Content-Disposition: form-data; name="worker.js"; filename="worker.js"\r\n')
      ..write('Content-Type: application/javascript+module\r\n\r\n')
      ..write('$scriptSource\r\n')
      ..write('--$boundary--\r\n');

    final uploadResp = await _cfRequest(
      method: 'PUT',
      path: '/accounts/$cleanAccount/workers/scripts/$cleanName',
      token: cleanToken,
      contentType: 'multipart/form-data; boundary=$boundary',
      rawBody: bodyBuf.toString(),
    );

    if (uploadResp['success'] != true) {
      throw Exception('Worker 上传失败: ${jsonEncode(uploadResp['errors'])}');
    }

    // 3. 开启 workers.dev 子域（便于立即生效测试）
    try {
      await _cfRequest(
        method: 'POST',
        path: '/accounts/$cleanAccount/workers/scripts/$cleanName/subdomain',
        token: cleanToken,
        contentType: 'application/json',
        rawBody: jsonEncode({'enabled': true}),
      );
    } catch (_) {
      // 忽略子域已启用等非致命错误
    }

    // 4. 获取最终 Worker Host
    String host = customDomain.trim();
    if (host.isEmpty) {
      final subResp = await _cfRequest(
        method: 'GET',
        path: '/accounts/$cleanAccount/workers/subdomain',
        token: cleanToken,
      );
      final sub = (subResp['result']?['subdomain'] as String?) ?? '';
      host = sub.isNotEmpty
          ? '$cleanName.$sub.workers.dev'
          : '$cleanName.workers.dev';
    }

    return WorkerDeployResult(
      workerHost: host,
      uuid: cleanUuid,
      message: 'Worker [$cleanName] 已部署成功！入口域名: $host',
    );
  }

  /// 将三网优选 IP 批量生成 VLESS 节点链接列表
  static List<String> buildVlessLinks({
    required String workerHost,
    required String uuid,
    required List<IpScanResult> ips,
    String path = '/?ed=2560',
  }) {
    final host = workerHost
        .trim()
        .replaceFirst(RegExp(r'^https?://'), '')
        .split('/')
        .first;
    final encodedPath = Uri.encodeComponent(path);
    final out = <String>[];

    for (var i = 0; i < ips.length; i++) {
      final item = ips[i];
      if (item.grade == '超时/淘汰') continue;
      final baseLabel = item.tag.isNotEmpty
          ? '${item.tag}-${item.grade}'
          : '3Net-${i + 1}-${item.grade}';
      final speedPart =
          (item.downloadSpeedMBps != null && item.downloadSpeedMBps! > 0)
              ? '-${item.downloadSpeedMBps!.toStringAsFixed(1)}MB/s'
              : '';
      final remark = Uri.encodeComponent('$baseLabel$speedPart');
      out.add(
        'vless://$uuid@${item.ip}:${item.port}'
        '?encryption=none&security=tls&sni=$host&fp=chrome'
        '&type=ws&host=$host&path=$encodedPath#$remark',
      );
    }
    return out;
  }

  /// 生成 Base64 订阅内容（可直接导入 v2rayN / Shadowrocket 等）
  static String buildBase64Sub(List<String> links) {
    return base64Encode(utf8.encode(links.join('\n')));
  }

  Future<Map<String, dynamic>> _cfRequest({
    required String method,
    required String path,
    required String token,
    String? contentType,
    String? rawBody,
  }) async {
    final client = HttpClient()..connectionTimeout = const Duration(seconds: 20);
    try {
      final req = await client.openUrl(method, Uri.parse('$_cfApi$path'));
      req.headers.set('Authorization', 'Bearer $token');
      if (contentType != null) {
        req.headers.set('Content-Type', contentType);
      }
      if (rawBody != null) {
        req.add(utf8.encode(rawBody));
      }
      final resp = await req.close().timeout(const Duration(seconds: 30));
      final text = await resp.transform(utf8.decoder).join();
      final decoded = jsonDecode(text) as Map<String, dynamic>;
      if (resp.statusCode < 200 || resp.statusCode >= 300) {
        throw Exception(
          'CF API ${resp.statusCode}: ${jsonEncode(decoded['errors'] ?? text)}',
        );
      }
      return decoded;
    } finally {
      client.close(force: true);
    }
  }

  /// 内置精简标准 VLESS-over-WS Worker 代码（支持 ProxyIP 回退）
  static String _buildWorkerScript(String uuid, String proxyIp) {
    final safeUuid = uuid.replaceAll('-', '').toLowerCase();
    final safeProxy = proxyIp.replaceAll("'", '');
    return '''
import { connect } from 'cloudflare:sockets';

const USER_ID = '$safeUuid';
const PROXY_IP = '$safeProxy';

export default {
  async fetch(request) {
    const upgrade = request.headers.get('Upgrade');
    if (!upgrade || upgrade.toLowerCase() !== 'websocket') {
      return new Response('OK', { status: 200 });
    }
    return handleVlessWs(request);
  }
};

async function handleVlessWs(request) {
  const pair = new WebSocketPair();
  const [client, server] = Object.values(pair);
  server.accept();

  let remoteSocket = null;
  const earlyHeader = request.headers.get('sec-websocket-protocol') || '';
  const readable = makeReadableWsStream(server, earlyHeader);

  readable.pipeTo(new WritableStream({
    async write(chunk) {
      if (remoteSocket) {
        const writer = remoteSocket.writable.getWriter();
        await writer.write(chunk);
        writer.releaseLock();
        return;
      }
      const parsed = parseVlessHeader(chunk);
      if (parsed.error) throw new Error(parsed.error);
      const respHeader = new Uint8Array([parsed.version, 0]);
      const rawData = chunk.slice(parsed.rawIndex);

      async function dial(host, port) {
        const sock = connect({ hostname: host, port });
        const w = sock.writable.getWriter();
        await w.write(rawData);
        w.releaseLock();
        return sock;
      }

      try {
        remoteSocket = await dial(parsed.address, parsed.port);
      } catch (e) {
        if (!PROXY_IP) throw e;
        const [pHost, pPort] = PROXY_IP.split(':');
        remoteSocket = await dial(pHost, Number(pPort) || parsed.port);
      }
      pipeRemoteToWs(remoteSocket, server, respHeader);
    }
  })).catch(() => {
    try { server.close(); } catch {}
  });

  return new Response(null, { status: 101, webSocket: client });
}

function makeReadableWsStream(ws, earlyHeader) {
  return new ReadableStream({
    start(controller) {
      if (earlyHeader) {
        try {
          const b64 = earlyHeader.replace(/-/g, '+').replace(/_/g, '/');
          const bin = atob(b64);
          const buf = new Uint8Array(bin.length);
          for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
          controller.enqueue(buf.buffer);
        } catch {}
      }
      ws.addEventListener('message', e => controller.enqueue(e.data));
      ws.addEventListener('close', () => { try { controller.close(); } catch {} });
      ws.addEventListener('error', err => controller.error(err));
    }
  });
}

function pipeRemoteToWs(sock, ws, respHeader) {
  let sentHeader = false;
  sock.readable.pipeTo(new WritableStream({
    write(chunk) {
      if (ws.readyState !== 1) return;
      if (!sentHeader) {
        sentHeader = true;
        const combined = new Uint8Array(respHeader.byteLength + chunk.byteLength);
        combined.set(respHeader, 0);
        combined.set(new Uint8Array(chunk), respHeader.byteLength);
        ws.send(combined.buffer);
      } else {
        ws.send(chunk);
      }
    }
  })).catch(() => { try { ws.close(); } catch {} });
}

function parseVlessHeader(buffer) {
  if (buffer.byteLength < 24) return { error: 'short header' };
  const view = new DataView(buffer);
  const version = view.getUint8(0);
  const bytes = new Uint8Array(buffer.slice(1, 17));
  const idHex = Array.from(bytes).map(b => b.toString(16).padLeft ? b.toString(16).padStart(2, '0') : ('0' + b.toString(16)).slice(-2)).join('');
  if (idHex !== USER_ID) return { error: 'invalid uuid' };
  const optLen = view.getUint8(17);
  const cmd = view.getUint8(18 + optLen);
  if (cmd !== 1) return { error: 'tcp only' };
  let idx = 19 + optLen;
  const port = view.getUint16(idx);
  idx += 2;
  const addrType = view.getUint8(idx++);
  let address = '';
  if (addrType === 1) {
    address = new Uint8Array(buffer.slice(idx, idx + 4)).join('.');
    idx += 4;
  } else if (addrType === 2) {
    const len = view.getUint8(idx++);
    address = new TextDecoder().decode(buffer.slice(idx, idx + len));
    idx += len;
  } else if (addrType === 3) {
    const segs = [];
    for (let i = 0; i < 8; i++) segs.push(view.getUint16(idx + i * 2).toString(16));
    address = segs.join(':');
    idx += 16;
  } else {
    return { error: 'bad addrType' };
  }
  return { version, address, port, rawIndex: idx };
}
''';
  }
}

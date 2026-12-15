// ScanRDP 0.1.0 — first-contact (TOFU) fingerprint confirmation.
//
// The Rust handshake pushes a "direct_ip_tofu_confirm" global event with the
// peer IP, the real fingerprint and a pending config key, then waits. This
// dialog shows the fingerprint, and answers through the already-generated
// mainSetOption FFI: "Y" pins the key, "N" (or any failure) refuses it.

import 'package:flutter/material.dart';

import '../../common.dart';
import '../../models/platform_model.dart';

Future<void> showDirectIpTofuConfirmDialog(Map<String, dynamic> evt) async {
  final ip = evt['ip']?.toString() ?? '';
  final fp = evt['fingerprint']?.toString() ?? '';
  final key = evt['key']?.toString() ?? '';
  if (ip.isEmpty || fp.isEmpty || key.isEmpty) return;

  Future<void> answer(String v) async {
    try {
      await bind.mainSetOption(key: key, value: v);
    } catch (_) {
      // Best effort: the Rust side times out and refuses if nothing arrives.
      try {
        await bind.mainSetOption(key: key, value: 'N');
      } catch (_) {}
    }
  }

  final ctx = globalKey.currentContext;
  if (ctx == null) {
    await answer('N');
    return;
  }

  bool? trusted;
  try {
    trusted = await showDialog<bool>(
      context: ctx,
      barrierDismissible: false,
      builder: (c) => AlertDialog(
        title: const Text('首次连接到此设备', style: TextStyle(fontSize: 16)),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('即将首次连接 $ip。请与被控端显示的身份指纹核对，确认一致后再信任。',
                style: const TextStyle(fontSize: 12.5, height: 1.5)),
            const SizedBox(height: 14),
            Container(
              width: double.infinity,
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 11),
              decoration: BoxDecoration(
                  color: const Color(0xFFF4F7FC),
                  border: Border.all(color: const Color(0xFFDCE7F5)),
                  borderRadius: BorderRadius.circular(6)),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  const Text('身份指纹',
                      style: TextStyle(fontSize: 10.5, color: Color(0xFF8A8F9B))),
                  const SizedBox(height: 4),
                  Text(fp,
                      style: const TextStyle(
                          fontSize: 17,
                          fontFamily: 'monospace',
                          fontWeight: FontWeight.w600,
                          letterSpacing: 1.2,
                          color: Color(0xFF16233A))),
                ],
              ),
            ),
            const SizedBox(height: 12),
            const Text('信任之后该指纹将与此 IP 绑定；若对端身份变更，连接会被拒绝。',
                style: TextStyle(fontSize: 11, color: Color(0xFF8A8F9B), height: 1.4)),
          ],
        ),
        actions: [
          TextButton(
              onPressed: () => Navigator.pop(c, false), child: const Text('拒绝')),
          FilledButton(
              onPressed: () => Navigator.pop(c, true),
              child: const Text('信任并连接')),
        ],
      ),
    );
  } catch (_) {
    await answer('N');
    return;
  }
  await answer(trusted == true ? 'Y' : 'N');
}

// ScanRDP 0.1.0 — LAN direct-IP home page.
//
// Replaces the stock RustDesk "ID + peer tabs" right pane with the UI agreed
// in the Windows mockups: local IPv4 list, plain-IP connect bar, connection
// security (TOFU fingerprint + editable whitelist) and a static address book.
//
// No new FFI functions are used: everything below goes through the already
// generated bridge (mainGetLocalIpv4List / mainGetDirectIpFingerprint /
// mainSetDirectIpWhitelist) plus the generic option getters/setters.

import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';

import '../../common.dart';
import '../../consts.dart';
import '../../models/platform_model.dart';

const String _kIpBook = 'direct-ip-book';
const String _kWhitelist = 'whitelist';
const String _kAliasPrefix = 'scanrdp-alias-';
const String _kDefaultWhitelist = '0.0.0.0/0';

const Color _kInk = Color(0xFF16233A);
const Color _kMuted = Color(0xFF8A8F9B);
const Color _kLabel = Color(0xFF5C6070);
const Color _kBorder = Color(0xFFE8EAEE);
const Color _kBlue = Color(0xFF0F6CBD);

class ScanRdpHomePage extends StatefulWidget {
  const ScanRdpHomePage({Key? key}) : super(key: key);

  @override
  State<ScanRdpHomePage> createState() => _ScanRdpHomePageState();
}

class _ScanRdpHomePageState extends State<ScanRdpHomePage> {
  List<String> _localIps = [];
  List<_BookEntry> _book = [];
  Set<String> _pinnedIps = {};
  String _whitelist = _kDefaultWhitelist;
  bool _acceptIncoming = false;
  bool _editingWhitelist = false;
  bool _whitelistInvalid = false;

  final TextEditingController _ipController = TextEditingController();
  final TextEditingController _wlController = TextEditingController();
  // Only the fingerprint row needs to react to typing, not the whole page.
  final ValueNotifier<String> _currentFingerprint = ValueNotifier<String>('');
  Timer? _refreshTimer;

  @override
  void initState() {
    super.initState();
    _reloadLocalIps();
    _reloadBook();
    _reloadWhitelist();
    _reloadAcceptIncoming();
    // Typing only updates a small ValueNotifier, never rebuilds the whole page.
    _ipController.addListener(_refreshCurrentFingerprint);
    // NIC changes (Wi-Fi -> Ethernet, VPN) and service state are polled rarely;
    // mainGetLocalIpv4List enumerates interfaces on the UI isolate, so a 1s/3s
    // timer here is what made the client stutter. Values are deduped below.
    _refreshTimer = Timer.periodic(const Duration(seconds: 15), (_) {
      if (!mounted) return;
      _reloadLocalIps();
      _reloadAcceptIncoming();
    });
  }

  @override
  void dispose() {
    _refreshTimer?.cancel();
    _ipController.removeListener(_refreshCurrentFingerprint);
    _ipController.dispose();
    _wlController.dispose();
    _currentFingerprint.dispose();
    super.dispose();
  }

  /// One sync FFI call per IP change (not per frame).
  void _refreshCurrentFingerprint() {
    final ip = _ipController.text.trim();
    final fp = _isIpv4(ip) ? bind.mainGetDirectIpFingerprint(ip: ip) : '';
    if (_currentFingerprint.value != fp) _currentFingerprint.value = fp;
  }

  void _reloadLocalIps() {
    try {
      final list = (jsonDecode(bind.mainGetLocalIpv4List()) as List<dynamic>)
          .map((e) => e.toString())
          .toList();
      if (!_sameList(list, _localIps) && mounted) {
        setState(() => _localIps = list);
      }
    } catch (_) {}
  }

  static bool _sameList(List<String> a, List<String> b) {
    if (a.length != b.length) return false;
    for (var i = 0; i < a.length; i++) {
      if (a[i] != b[i]) return false;
    }
    return true;
  }

  void _reloadBook() {
    final raw = bind.mainGetOptionSync(key: _kIpBook);
    final entries = <_BookEntry>[];
    for (final part in raw.split(',')) {
      final ip = part.trim();
      if (ip.isEmpty || !_isIpv4(ip)) continue;
      final alias = bind.getLocalFlutterOption(k: '$_kAliasPrefix$ip');
      entries.add(_BookEntry(ip, alias));
    }
    // Cache every pinned fingerprint once, when the book changes. Building the
    // rows must never cross the FFI boundary.
    final pinned = <String>{};
    for (final e in entries) {
      if (bind.mainGetDirectIpFingerprint(ip: e.ip).isNotEmpty) {
        pinned.add(e.ip);
      }
    }
    if (mounted) {
      setState(() {
        _book = entries;
        _pinnedIps = pinned;
      });
    }
  }

  void _reloadWhitelist() {
    final v = bind.mainGetOptionSync(key: _kWhitelist).trim();
    if (mounted) setState(() => _whitelist = v.isEmpty ? _kDefaultWhitelist : v);
  }

  void _reloadAcceptIncoming() {
    final v = bind.mainGetOptionSync(key: kOptionDirectServer) == 'Y';
    if (v != _acceptIncoming && mounted) {
      setState(() => _acceptIncoming = v);
    }
  }

  Future<void> _setAcceptIncoming(bool v) async {
    setState(() => _acceptIncoming = v);
    try {
      // direct_server() polls this option once per second and starts/stops the
      // fixed-port listener (and its firewall rule) accordingly.
      await bind.mainSetOption(key: kOptionDirectServer, value: v ? 'Y' : 'N');
    } catch (e) {
      setState(() => _acceptIncoming = !v);
      _toast('接入开关设置失败：$e');
    }
  }

  Future<void> _commitWhitelist() async {
    final v = _wlController.text.trim();
    if (!_validWhitelist(v)) {
      setState(() => _whitelistInvalid = true);
      return;
    }
    try {
      await bind.mainSetDirectIpWhitelist(v: v);
      setState(() {
        _whitelist = v;
        _whitelistInvalid = false;
        _editingWhitelist = false;
      });
    } catch (e) {
      setState(() => _whitelistInvalid = true);
      _toast('允许网段未生效：$e');
    }
  }

  Future<void> _addBookEntry() async {
    final ipController = TextEditingController();
    final aliasController = TextEditingController();
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('添加地址', style: TextStyle(fontSize: 15)),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            TextField(
              controller: ipController,
              autofocus: true,
              decoration: const InputDecoration(
                labelText: '被控端 IP',
                hintText: '192.168.1.23',
                isDense: true,
              ),
            ),
            const SizedBox(height: 10),
            TextField(
              controller: aliasController,
              decoration: const InputDecoration(
                labelText: '备注（可选）',
                hintText: '会议室 PC',
                isDense: true,
              ),
            ),
          ],
        ),
        actions: [
          TextButton(
              onPressed: () => Navigator.pop(ctx, false),
              child: const Text('取消')),
          FilledButton(
              onPressed: () => Navigator.pop(ctx, true),
              child: const Text('添加')),
        ],
      ),
    );
    if (ok != true) return;
    final ip = ipController.text.trim();
    if (!_isIpv4(ip)) {
      _toast('请输入合法的 IPv4 地址');
      return;
    }
    if (_book.any((e) => e.ip == ip)) {
      _toast('地址簿中已存在 $ip');
      return;
    }
    final alias = aliasController.text.trim();
    final next = List<_BookEntry>.from(_book)..add(_BookEntry(ip, alias));
    await _saveBook(next);
    await bind.setLocalFlutterOption(k: '$_kAliasPrefix$ip', v: alias);
    _reloadBook();
  }

  Future<void> _removeBookEntry(_BookEntry e) async {
    final next = List<_BookEntry>.from(_book)..removeWhere((x) => x.ip == e.ip);
    await _saveBook(next);
    await bind.setLocalFlutterOption(k: '$_kAliasPrefix${e.ip}', v: '');
    _reloadBook();
  }

  Future<void> _saveBook(List<_BookEntry> entries) async {
    await bind.mainSetOption(
        key: _kIpBook, value: entries.map((e) => e.ip).join(','));
  }

  void _connectTo(String ip) {
    final v = ip.trim();
    if (!_isIpv4(v)) {
      _toast('请输入合法的被控端 IP');
      return;
    }
    _ipController.text = v;
    connect(context, v);
  }

  void _toast(String msg) {
    if (!mounted) return;
    ScaffoldMessenger.maybeOf(context)?.showSnackBar(
        SnackBar(content: Text(msg), duration: const Duration(seconds: 3)));
  }

  @override
  Widget build(BuildContext context) {
    return Container(
      color: const Color(0xFFF7F9FC),
      child: Column(
        children: [
          Expanded(
            child: SingleChildScrollView(
              padding: const EdgeInsets.all(18),
              child: LayoutBuilder(builder: (ctx, c) {
                // Narrow window: stack the two columns instead of overflowing.
                if (c.maxWidth < 700) {
                  return Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      _buildLeftColumn(),
                      const SizedBox(height: 14),
                      _buildAddressBook(),
                    ],
                  );
                }
                return Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    SizedBox(width: 350, child: _buildLeftColumn()),
                    const SizedBox(width: 16),
                    Expanded(child: _buildAddressBook()),
                  ],
                );
              }),
            ),
          ),
          _buildStatusBar(),
        ],
      ),
    );
  }

  Widget _buildLeftColumn() {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        _buildLocalIpCard(),
        const SizedBox(height: 14),
        _buildConnectCard(),
        const SizedBox(height: 14),
        _buildSecurityCard(),
      ],
    );
  }

  Widget _card({required Widget child}) => RepaintBoundary(
        child: Container(
        padding: const EdgeInsets.fromLTRB(16, 15, 16, 16),
        decoration: BoxDecoration(
          color: Colors.white,
          border: Border.all(color: _kBorder),
          borderRadius: BorderRadius.circular(9),
          boxShadow: const [
            BoxShadow(color: Color(0x0A142032), blurRadius: 2, offset: Offset(0, 1))
          ],
        ),
        child: child,
      ));

  Widget _cardTitle(String text, {String? badge}) => Row(
        mainAxisAlignment: MainAxisAlignment.spaceBetween,
        children: [
          Text(text,
              style: const TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w600,
                  color: _kLabel,
                  letterSpacing: 0.3)),
          if (badge != null)
            Container(
              padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
              decoration: BoxDecoration(
                color: const Color(0xFFE8F2FF),
                border: Border.all(color: const Color(0xFFCFE2FB)),
                borderRadius: BorderRadius.circular(20),
              ),
              child: Text(badge,
                  style: const TextStyle(
                      fontSize: 10, fontWeight: FontWeight.w600, color: _kBlue)),
            ),
        ],
      );

  Widget _buildLocalIpCard() {
    final main = _localIps.isEmpty ? '未检测到 IPv4' : _localIps.first;
    final others = _localIps.length > 1 ? _localIps.sublist(1) : <String>[];
    return _card(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          _cardTitle('本机地址', badge: '物理网卡优先'),
          const SizedBox(height: 12),
          Text(main,
              style: const TextStyle(
                  fontSize: 26,
                  fontWeight: FontWeight.w600,
                  color: _kInk,
                  letterSpacing: -0.5)),
          if (others.isNotEmpty)
            Padding(
              padding: const EdgeInsets.only(top: 8),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  const Padding(
                    padding: EdgeInsets.only(top: 5),
                    child: CircleAvatar(radius: 2.5, backgroundColor: Color(0xFFC8CCD5)),
                  ),
                  const SizedBox(width: 6),
                  Expanded(
                    child: Text('其他地址：${others.join('、')}',
                        style: const TextStyle(fontSize: 11.5, color: _kMuted)),
                  ),
                ],
              ),
            ),
          const SizedBox(height: 14),
          Container(
            padding: const EdgeInsets.only(top: 13),
            decoration: const BoxDecoration(
                border: Border(top: BorderSide(color: Color(0xFFF0F1F4)))),
            child: Row(
              mainAxisAlignment: MainAxisAlignment.spaceBetween,
              children: [
                Row(children: [
                  CircleAvatar(
                      radius: 4,
                      backgroundColor: _acceptIncoming
                          ? const Color(0xFF32BEA6)
                          : const Color(0xFFC9CDD6)),
                  const SizedBox(width: 7),
                  Text(_acceptIncoming ? '已开放接入' : '未开放接入',
                      style: const TextStyle(
                          fontSize: 12,
                          fontWeight: FontWeight.w600,
                          color: _kMuted)),
                ]),
                Row(children: [
                  const Text('允许接入', style: TextStyle(fontSize: 11.5, color: _kLabel)),
                  const SizedBox(width: 6),
                  SizedBox(
                    height: 22,
                    child: Switch(
                      value: _acceptIncoming,
                      onChanged: _setAcceptIncoming,
                      materialTapTargetSize: MaterialTapTargetSize.shrinkWrap,
                    ),
                  ),
                ]),
              ],
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildConnectCard() {
    return _card(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          _cardTitle('连接到'),
          const SizedBox(height: 13),
          const Text('被控端 IP',
              style: TextStyle(fontSize: 11.5, color: _kLabel)),
          const SizedBox(height: 7),
          Row(children: [
            Expanded(
              child: SizedBox(
                height: 38,
                child: TextField(
                  controller: _ipController,
                  keyboardType: TextInputType.number,
                  style: const TextStyle(fontSize: 14, color: _kInk),
                  decoration: InputDecoration(
                    hintText: '输入被控端 IP',
                    hintStyle: const TextStyle(fontSize: 13, color: Color(0xFFB4B9C4)),
                    contentPadding: const EdgeInsets.symmetric(horizontal: 11, vertical: 9),
                    enabledBorder: OutlineInputBorder(
                        borderRadius: BorderRadius.circular(6),
                        borderSide: const BorderSide(color: Color(0xFFDFE3EA))),
                    focusedBorder: OutlineInputBorder(
                        borderRadius: BorderRadius.circular(6),
                        borderSide: const BorderSide(color: _kBlue)),
                    isDense: true,
                  ),
                  onSubmitted: (_) => _connectTo(_ipController.text),
                ),
              ),
            ),
            const SizedBox(width: 9),
            SizedBox(
              height: 38,
              child: FilledButton(
                style: FilledButton.styleFrom(
                    backgroundColor: _kBlue,
                    shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(6))),
                onPressed: () => _connectTo(_ipController.text),
                child: const Text('连接', style: TextStyle(fontSize: 12.5)),
              ),
            ),
          ]),
        ],
      ),
    );
  }

  Widget _buildSecurityCard() {
    // Only the fingerprint row listens to the cached ValueNotifier, so typing
    // never rebuilds the cards or crosses the FFI boundary per frame.
    return _card(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          _cardTitle('连接安全'),
          const SizedBox(height: 6),
          _secRow(Icons.lock_outline, '传输加密', '已加密 · TOFU'),
          ValueListenableBuilder<String>(
            valueListenable: _currentFingerprint,
            builder: (_, fp, __) => _secRow(Icons.shield_outlined, '身份指纹',
                fp.isEmpty ? '首次连接时确认' : fp, mono: fp.isNotEmpty),
          ),
          _buildWhitelistRow(),
        ],
      ),
    );
  }

  Widget _secRow(IconData icon, String k, String v, {bool mono = false}) =>
      Padding(
        padding: const EdgeInsets.symmetric(vertical: 8),
        child: Row(children: [
          Icon(icon, size: 15, color: const Color(0xFF9AA1AE)),
          const SizedBox(width: 9),
          SizedBox(
              width: 72,
              child: Text(k, style: const TextStyle(fontSize: 11.5, color: _kLabel))),
          Expanded(
            child: Align(
              alignment: Alignment.centerRight,
              child: Text(v,
                  style: TextStyle(
                      fontSize: 11.5,
                      color: mono ? _kInk : const Color(0xFF6B7280),
                      fontFamily: mono ? 'monospace' : null,
                      fontWeight: mono ? FontWeight.w600 : FontWeight.normal)),
            ),
          ),
        ]),
      );

  Widget _buildWhitelistRow() {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 8),
      child: Row(children: [
        const Icon(Icons.public, size: 15, color: Color(0xFF9AA1AE)),
        const SizedBox(width: 9),
        const SizedBox(
            width: 72,
            child: Text('允许网段', style: TextStyle(fontSize: 11.5, color: _kLabel))),
        Expanded(
          child: Align(
            alignment: Alignment.centerRight,
            child: _editingWhitelist ? _wlEditor() : _wlReadable(),
          ),
        ),
      ]),
    );
  }

  Widget _wlReadable() => Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          InkWell(
            onTap: () {
              _wlController.text = _whitelist;
              setState(() {
                _editingWhitelist = true;
                _whitelistInvalid = false;
              });
            },
            borderRadius: BorderRadius.circular(4),
            child: const Padding(
              padding: EdgeInsets.all(3),
              child: Icon(Icons.edit_outlined, size: 14, color: _kBlue),
            ),
          ),
          const SizedBox(width: 6),
          Text(_whitelist,
              style: const TextStyle(fontSize: 11.5, color: Color(0xFF6B7280))),
        ],
      );

  Widget _wlEditor() => Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          SizedBox(
            width: 140,
            height: 28,
            child: TextField(
              controller: _wlController,
              autofocus: true,
              style: const TextStyle(fontSize: 11.5),
              decoration: InputDecoration(
                contentPadding: const EdgeInsets.symmetric(horizontal: 7, vertical: 6),
                isDense: true,
                enabledBorder: OutlineInputBorder(
                    borderRadius: BorderRadius.circular(4),
                    borderSide: BorderSide(
                        color: _whitelistInvalid ? Colors.red : const Color(0xFFDFE3EA))),
                focusedBorder: OutlineInputBorder(
                    borderRadius: BorderRadius.circular(4),
                    borderSide: BorderSide(
                        color: _whitelistInvalid ? Colors.red : _kBlue)),
              ),
              onSubmitted: (_) => _commitWhitelist(),
            ),
          ),
          const SizedBox(width: 4),
          InkWell(
            onTap: _commitWhitelist,
            borderRadius: BorderRadius.circular(4),
            child: const Padding(
              padding: EdgeInsets.all(3),
              child: Icon(Icons.check, size: 15, color: Color(0xFF2E9E6B)),
            ),
          ),
        ],
      );

  Widget _buildAddressBook() {
    return _card(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: [
              const Text('地址簿',
                  style: TextStyle(
                      fontSize: 12,
                      fontWeight: FontWeight.w600,
                      color: _kLabel,
                      letterSpacing: 0.3)),
              InkWell(
                onTap: _addBookEntry,
                borderRadius: BorderRadius.circular(5),
                child: Container(
                  width: 24,
                  height: 24,
                  decoration: BoxDecoration(
                      color: const Color(0xFFF0F5FC),
                      borderRadius: BorderRadius.circular(5),
                      border: Border.all(color: const Color(0xFFDCE7F5))),
                  child: const Icon(Icons.add, size: 16, color: _kBlue),
                ),
              ),
            ],
          ),
          const SizedBox(height: 10),
          if (_book.isEmpty)
            const Padding(
              padding: EdgeInsets.symmetric(vertical: 26),
              child: Center(
                  child: Text('地址簿为空，点 + 添加被控端 IP',
                      style: TextStyle(fontSize: 11.5, color: _kMuted))),
            )
          else
            ..._book.map((e) => _bookRow(e)),
        ],
      ),
    );
  }

  Widget _bookRow(_BookEntry e) {
    final pinned = _pinnedIps.contains(e.ip);
    return RepaintBoundary(child: InkWell(
      onTap: () => _connectTo(e.ip),
      borderRadius: BorderRadius.circular(6),
      child: Container(
        margin: const EdgeInsets.only(bottom: 6),
        padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 10),
        decoration: BoxDecoration(
            color: const Color(0xFFFAFBFD),
            border: Border.all(color: const Color(0xFFEEF0F4)),
            borderRadius: BorderRadius.circular(6)),
        child: Row(children: [
          CircleAvatar(
              radius: 3.5,
              backgroundColor: pinned
                  ? const Color(0xFF32BEA6)
                  : const Color(0xFFC9CDD6)),
          const SizedBox(width: 9),
          const Icon(Icons.desktop_windows_outlined,
              size: 18, color: Color(0xFF7A8494)),
          const SizedBox(width: 10),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(e.ip,
                    style: const TextStyle(
                        fontSize: 13,
                        fontWeight: FontWeight.w600,
                        color: _kInk)),
                const SizedBox(height: 2),
                Text(e.alias.isEmpty ? (pinned ? '已信任' : '尚未建立信任') : e.alias,
                    style: const TextStyle(fontSize: 10.5, color: _kMuted)),
              ],
            ),
          ),
          IconButton(
            icon: const Icon(Icons.close, size: 14, color: Color(0xFFB4B9C4)),
            onPressed: () => _removeBookEntry(e),
            constraints: const BoxConstraints(),
            padding: const EdgeInsets.all(4),
            splashRadius: 14,
            tooltip: '移除',
          ),
          const SizedBox(width: 4),
          const Icon(Icons.arrow_forward, size: 15, color: _kBlue),
        ]),
      ),
    ));
  }

  Widget _buildStatusBar() {
    return Container(
      height: 30,
      padding: const EdgeInsets.symmetric(horizontal: 16),
      decoration: const BoxDecoration(
          color: Colors.white,
          border: Border(top: BorderSide(color: _kBorder))),
      child: Row(children: [
        const Icon(Icons.lock_outline, size: 12, color: _kMuted),
        const SizedBox(width: 5),
        const Text('端到端加密会话', style: TextStyle(fontSize: 10.5, color: _kMuted)),
        const SizedBox(width: 18),
        const Icon(Icons.shield_outlined, size: 12, color: _kMuted),
        const SizedBox(width: 5),
        const Text('防火墙已自动放行', style: TextStyle(fontSize: 10.5, color: _kMuted)),
        const Spacer(),
        RichText(
          text: const TextSpan(
            style: TextStyle(fontSize: 10.5, color: _kMuted),
            children: [
              TextSpan(
                  text: 'Version 0.1.0',
                  style: TextStyle(fontWeight: FontWeight.w700, color: _kLabel)),
              TextSpan(text: ' 基于 RustDesk 1.5.5 构建'),
            ],
          ),
        ),
      ]),
    );
  }
}

class _BookEntry {
  final String ip;
  final String alias;
  _BookEntry(this.ip, this.alias);
}

bool _isIpv4(String s) {
  final parts = s.split('.');
  if (parts.length != 4) return false;
  for (final p in parts) {
    final n = int.tryParse(p);
    if (n == null || n < 0 || n > 255) return false;
    // Reject leading zeros like "01" to keep the book canonical.
    if (p.length > 1 && p.startsWith('0')) return false;
  }
  return true;
}

bool _validWhitelist(String v) {
  if (v.isEmpty) return false;
  for (final raw in v.split(',')) {
    final part = raw.trim();
    if (part.isEmpty) return false;
    final bits = part.split('/');
    if (bits.length > 2 || !_isIpv4(bits[0])) return false;
    if (bits.length == 2) {
      final n = int.tryParse(bits[1]);
      if (n == null || n < 0 || n > 32) return false;
    }
  }
  return true;
}

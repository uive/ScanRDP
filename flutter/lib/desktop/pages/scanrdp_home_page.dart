// ScanRDP 0.1.1 — LAN direct-IP home page.
//
// Replaces the stock RustDesk "ID + peer tabs" right pane with the UI agreed
// in the Windows mockups: local IPv4 list, plain-IP connect bar, connection
// security (pinned fingerprint + editable whitelist), the trusted-controller
// list and a self-maintaining recent-connections list.
//
// No new FFI functions are used: everything below goes through the already
// generated bridge (mainGetLocalIpv4List / mainGetDirectIpFingerprint /
// mainSetDirectIpWhitelist / mainGetTrustedDirectIpPeers /
// mainRevokeDirectIpTrust / mainGetRecentDirectIp /
// mainRemoveRecentDirectIp / mainClearRecentDirectIp) plus the generic option
// getters/setters.
//
// The reachability probe also needs no FFI: the responder lives in Rust
// (`src/direct_ip_probe.rs`) and the prober is the UDP socket below, so the
// dot in front of a recent entry says whether that address answers and whether
// it currently accepts direct-IP sessions.

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:flutter/material.dart';

import '../../common.dart';
import '../../consts.dart';
import '../../models/platform_model.dart';

const String _kWhitelist = 'whitelist';
const String _kDefaultWhitelist = '0.0.0.0/0';
// Written by the Rust side after every firewall attempt; see
// `direct_ip::OPTION_FIREWALL_STATE`. Creating the rule needs administrator
// rights, so on a normal launch it is "failed: ..." and only the in-process
// whitelist check is actually enforcing the segment.
const String _kFirewallState = 'direct-ip-firewall';

const Color _kInk = Color(0xFF16233A);
const Color _kMuted = Color(0xFF8A8F9B);
const Color _kLabel = Color(0xFF5C6070);
const Color _kBorder = Color(0xFFE8EAEE);
const Color _kBlue = Color(0xFF0F6CBD);

// Reachability probe: one UDP datagram each way, on the same port number as the
// session port. The wire format is documented in `src/direct_ip_probe.rs`.
const int _kProbePort = 929;
const String _kProbeMagic = 'SCANRDP-PROBE';
const String _kProbeReplyMagic = 'SCANRDP-PROBE-OK';
const String _kProbeProto = '1';
const String _kProbeTokenPrefix = 'ScanRDP-';
const Duration _kProbeTimeout = Duration(milliseconds: 1200);
const Duration _kProbeInterval = Duration(seconds: 15);
const int _kProbeConcurrency = 3;

// Probe dot: reachable and accepting, online but not accepting, and everything
// else (still probing, or no answer at all).
const Color _kProbeOnline = Color(0xFF32BEA6);
const Color _kProbeIdle = Color(0xFFF5A524);
const Color _kProbeUnknown = Color(0xFFC9CDD6);
// Version tag bar: the same build as this machine, or a different one.
const Color _kVersionSame = _kBlue;
const Color _kVersionDiff = Color(0xFFF08C2E);
// Shown until `mainGetVersion` answers. The Rust side stamps the same version
// into the probe token, so the tag and the bottom-right label cannot disagree.
const String _kFallbackVersion = '0.1.2';

class ScanRdpHomePage extends StatefulWidget {
  const ScanRdpHomePage({Key? key}) : super(key: key);

  @override
  State<ScanRdpHomePage> createState() => _ScanRdpHomePageState();
}

class _ScanRdpHomePageState extends State<ScanRdpHomePage> {
  List<_LocalIp> _localIps = [];
  bool _ipRefreshing = false;

  /// This machine's own addresses, for skipping self-probes.
  Set<String> get _localIpSet => _localIps.map((e) => e.ip).toSet();
  List<_RecentEntry> _recent = [];
  List<_TrustedPeer> _trusted = [];
  String _whitelist = _kDefaultWhitelist;
  bool _acceptIncoming = false;
  // Whether this machine starts itself at logon so a controller can reach it
  // with nobody at the keyboard. Backed by the registry Run entry.
  bool _unattended = false;
  bool _unattendedBusy = false;
  bool _sasInstalled = false;
  bool _sasBusy = false;
  bool _editingWhitelist = false;
  bool _whitelistInvalid = false;
  // null: never checked, true: rule exists in the OS, false: it does not.
  bool? _firewallOk;
  bool _firewallChecking = false;

  final TextEditingController _ipController = TextEditingController();
  final TextEditingController _wlController = TextEditingController();
  // This machine's own fingerprint. Read once at startup and never updated:
  // it comes from the persisted long-term key pair, so it does not follow the
  // IP address or whatever is typed in the connect box.
  late final String _localFingerprint;
  // The version this build reports. Also what a peer's probe token is compared
  // against, so the tag and the bottom-right label can never disagree.
  String _appVersion = _kFallbackVersion;
  // Probe results by address; a missing entry means "not probed yet".
  final Map<String, _ProbeResult> _probes = {};
  final Map<String, int> _probeStartedAt = {};
  final Set<String> _probing = {};
  Timer? _refreshTimer;
  Timer? _recentTimer;
  Timer? _recentBurst;

  @override
  void initState() {
    super.initState();
    _localFingerprint = bind.mainGetLocalDirectIpFingerprint();
    _reloadLocalIps();
    _reloadRecent();
    _reloadWhitelist();
    _reloadAcceptIncoming();
    _reloadUnattended();
    _reloadSasService();
    _reloadFirewallState();
    _reloadTrustedPeers();
    // The version a peer's probe token is compared against comes from the same
    // place the responder stamps it, so the tag cannot drift from the label.
    bind.mainGetVersion().then((v) {
      final t = v.trim();
      if (mounted && t.isNotEmpty) setState(() => _appVersion = t);
    }).catchError((_) {});
    // NIC changes (Wi-Fi -> Ethernet, VPN) and service state are polled rarely;
    // mainGetLocalIpv4List enumerates interfaces on the UI isolate, so a 1s/3s
    // timer here is what made the client stutter. Values are deduped below.
    _refreshTimer = Timer.periodic(const Duration(seconds: 15), (_) {
      if (!mounted) return;
      _reloadLocalIps();
      _reloadAcceptIncoming();
      _reloadFirewallState();
      // A controller can be accepted from the connection manager while this
      // page is open, so the trusted list is refreshed on the same tick.
      _reloadTrustedPeers();
    });
    // The recent list is a small JSON read (no interface enumeration) and an
    // inbound session can land at any moment, so it polls faster. `_reloadRecent`
    // returns early when nothing changed, so a tick costs one FFI call.
    _recentTimer = Timer.periodic(const Duration(seconds: 2), (_) {
      if (!mounted) return;
      _reloadRecent();
      // The listener records the firewall outcome a moment after launch, so
      // pick it up here instead of waiting for the slow refresh tick.
      _reloadFirewallState();
      // Each address is probed at most every 15s, so this tick only costs a few
      // map lookups when nothing is due.
      _scheduleProbes();
    });
  }

  @override
  void dispose() {
    _refreshTimer?.cancel();
    _recentTimer?.cancel();
    _recentBurst?.cancel();
    _ipController.dispose();
    _wlController.dispose();
    super.dispose();
  }

  void _reloadLocalIps() {
    try {
      final list = _parseLocalIps(bind.mainGetLocalIpv4List());
      if (!_sameLocalIps(list, _localIps) && mounted) {
        setState(() => _localIps = list);
      }
    } catch (_) {}
  }

  /// Re-enumerate on demand. A NIC that just came up (or went down) is picked
  /// up here instead of waiting for the 15s refresh tick.
  Future<void> _refreshLocalIps() async {
    if (_ipRefreshing) return;
    setState(() => _ipRefreshing = true);
    // Enumeration runs on the UI isolate, so yield a frame first: the button
    // shows its spinner before the call blocks.
    await Future<void>.delayed(Duration.zero);
    try {
      final list = _parseLocalIps(bind.mainGetLocalIpv4List());
      if (mounted) setState(() => _localIps = list);
    } catch (_) {
    } finally {
      if (mounted) setState(() => _ipRefreshing = false);
    }
  }

  static List<_LocalIp> _parseLocalIps(String raw) {
    try {
      final decoded = jsonDecode(raw);
      if (decoded is! List) return const [];
      return decoded
          .whereType<Map<String, dynamic>>()
          .map((e) => _LocalIp(
                ip: e['ip']?.toString() ?? '',
                label: e['label']?.toString() ?? '',
              ))
          .where((e) => e.ip.isNotEmpty)
          .toList();
    } catch (_) {
      return const [];
    }
  }

  static bool _sameLocalIps(List<_LocalIp> a, List<_LocalIp> b) {
    if (a.length != b.length) return false;
    for (var i = 0; i < a.length; i++) {
      if (a[i].ip != b[i].ip || a[i].label != b[i].label) return false;
    }
    return true;
  }

  void _reloadRecent() {
    // The list is owned by the Rust side: only it sees inbound sessions, which
    // never pass through this page. Each entry already carries the peer's
    // pinned fingerprint, so nothing here crosses the FFI boundary per row.
    final entries = _parseRecent(bind.mainGetRecentDirectIp());
    // Polled every 2s, so bail out before rebuilding when the list is unchanged.
    if (_sameRecent(entries, _recent)) return;
    if (mounted) {
      setState(() => _recent = entries);
    }
  }

  static bool _sameRecent(List<_RecentEntry> a, List<_RecentEntry> b) {
    if (a.length != b.length) return false;
    for (var i = 0; i < a.length; i++) {
      if (a[i].ip != b[i].ip ||
          a[i].ts != b[i].ts ||
          a[i].dir != b[i].dir ||
          a[i].fp != b[i].fp) {
        return false;
      }
    }
    return true;
  }

  static List<_RecentEntry> _parseRecent(String raw) {
    if (raw.trim().isEmpty) return const [];
    try {
      final decoded = jsonDecode(raw);
      if (decoded is! List) return const [];
      final out = <_RecentEntry>[];
      for (final e in decoded) {
        if (e is! Map) continue;
        final ip = e['ip']?.toString() ?? '';
        if (!_isIpv4(ip)) continue;
        out.add(_RecentEntry(
          ip,
          (e['ts'] as num?)?.toInt() ?? 0,
          e['dir']?.toString() == 'in' ? _Dir.incoming : _Dir.outgoing,
          e['fp']?.toString() ?? '',
        ));
      }
      return out;
    } catch (_) {
      return const [];
    }
  }

  /// Start the probes that are due.
  ///
  /// Only addresses in the recent list are ever probed, in both directions, and
  /// never this machine's own addresses. Each address is retried at most every
  /// `_kProbeInterval` with at most `_kProbeConcurrency` in flight, so a list of
  /// ten entries costs a handful of datagrams every fifteen seconds.
  void _scheduleProbes() {
    if (!mounted) return;
    final ips = _recent.map((e) => e.ip).toSet();
    // An entry the user removed must not keep a stale result alive.
    _probes.removeWhere((ip, _) => !ips.contains(ip));
    _probeStartedAt.removeWhere((ip, _) => !ips.contains(ip));

    final now = DateTime.now().millisecondsSinceEpoch;
    for (final e in _recent) {
      if (_probing.length >= _kProbeConcurrency) return;
      if (_probing.contains(e.ip) || _localIpSet.contains(e.ip)) continue;
      final last = _probeStartedAt[e.ip] ?? 0;
      if (now - last < _kProbeInterval.inMilliseconds) continue;
      _probing.add(e.ip);
      _probeStartedAt[e.ip] = now;
      unawaited(_probe(e.ip).then((r) {
        _probing.remove(e.ip);
        if (!mounted) return;
        setState(() => _probes[e.ip] = r);
      }));
    }
  }

  /// Ask one address whether a ScanRDP build is answering there.
  ///
  /// Read-only by construction: a probe never pins a fingerprint, never touches
  /// trust and never records a session. Anything that is not a well-formed
  /// answer carrying our nonce counts as no answer.
  Future<_ProbeResult> _probe(String ip) async {
    RawDatagramSocket? sock;
    Timer? timer;
    try {
      sock = await RawDatagramSocket.bind(InternetAddress.anyIPv4, 0);
      final nonce = _probeNonce();
      final done = Completer<_ProbeResult>();
      timer = Timer(_kProbeTimeout, () {
        if (!done.isCompleted) done.complete(_ProbeResult.noAnswer);
      });
      sock.listen((event) {
        if (event != RawSocketEvent.read) return;
        final dg = sock?.receive();
        if (dg == null) return;
        final parsed = _parseProbeReply(dg, ip, nonce);
        if (parsed != null && !done.isCompleted) done.complete(parsed);
      });
      sock.send(
        utf8.encode('$_kProbeMagic $_kProbeProto $nonce'),
        InternetAddress(ip),
        _kProbePort,
      );
      return await done.future;
    } catch (_) {
      return _ProbeResult.noAnswer;
    } finally {
      timer?.cancel();
      sock?.close();
    }
  }

  static String _probeNonce() {
    final rnd = Random.secure();
    return List<int>.generate(8, (_) => rnd.nextInt(256))
        .map((b) => b.toRadixString(16).padLeft(2, '0'))
        .join();
  }

  /// Parse one datagram as the answer to our probe, or null when it is not one.
  static _ProbeResult? _parseProbeReply(Datagram dg, String ip, String nonce) {
    if (dg.address.address != ip) return null;
    final String text;
    try {
      text = utf8.decode(dg.data);
    } catch (_) {
      return null;
    }
    final f = text.split(' ');
    if (f.length != 5) return null;
    if (f[0] != _kProbeReplyMagic || f[1] != _kProbeProto || f[3] != nonce) {
      return null;
    }
    if (!f[2].startsWith(_kProbeTokenPrefix)) return null;
    final bool accept;
    if (f[4] == 'accept=on') {
      accept = true;
    } else if (f[4] == 'accept=off') {
      accept = false;
    } else {
      return null;
    }
    return _ProbeResult(
      online: true,
      accept: accept,
      version: f[2].substring(_kProbeTokenPrefix.length),
    );
  }

  /// The dot in front of an entry: reachable and accepting, online but not
  /// accepting, or nothing to report yet. The tooltip carries the detail, so the
  /// list itself stays free of status text.
  Widget _probeDot(String ip) {
    final r = _probes[ip];
    final Color color = (r == null || !r.online)
        ? _kProbeUnknown
        : (r.accept ? _kProbeOnline : _kProbeIdle);
    final String tip;
    if (r == null) {
      tip = '检测中';
    } else if (!r.online) {
      tip = '无应答';
    } else {
      final state = r.accept ? '可达 · 已开启接入' : '在线 · 未开启接入';
      tip = r.version.isEmpty ? state : '$state · 版本 ${r.version}';
    }
    return Tooltip(
      message: tip,
      child: CircleAvatar(radius: 3.5, backgroundColor: color),
    );
  }

  /// The peer's version as a tag, worded exactly like the bottom-right label.
  /// The bar on the left says whether it is this machine's build (blue) or a
  /// different one (orange); nothing is drawn when no version was reported.
  Widget _versionChip(String version) => Container(
        decoration: BoxDecoration(
          color: const Color(0xFFFAFBFD),
          border: Border.all(color: const Color(0xFFEEF0F4)),
          borderRadius: BorderRadius.circular(3),
        ),
        child: IntrinsicHeight(
          child: Row(mainAxisSize: MainAxisSize.min, children: [
            Container(
              width: 5,
              decoration: BoxDecoration(
                color: version == _appVersion ? _kVersionSame : _kVersionDiff,
                borderRadius:
                    const BorderRadius.horizontal(left: Radius.circular(2.5)),
              ),
            ),
            Padding(
              padding: const EdgeInsets.symmetric(horizontal: 5, vertical: 1.5),
              child: Text('Version $version',
                  style: const TextStyle(
                      fontSize: 10.5,
                      fontWeight: FontWeight.w700,
                      color: _kLabel)),
            ),
          ]),
        ),
      );

  Future<void> _removeRecentEntry(_RecentEntry e) async {
    try {
      await bind.mainRemoveRecentDirectIp(ip: e.ip);
    } catch (err) {
      _toast('移除失败：$err');
    }
    _reloadRecent();
  }

  Future<void> _clearRecent() async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('清空最近的连接', style: TextStyle(fontSize: 15)),
        content: const Text('仅清除本列表，不影响已记录的指纹和信任关系。',
            style: TextStyle(fontSize: 12.5, height: 1.5)),
        actions: [
          TextButton(
              onPressed: () => Navigator.pop(ctx, false),
              child: const Text('取消')),
          FilledButton(
              onPressed: () => Navigator.pop(ctx, true),
              child: const Text('清空')),
        ],
      ),
    );
    if (ok != true) return;
    bind.mainClearRecentDirectIp();
    _reloadRecent();
  }

  void _reloadWhitelist() {
    final v = bind.mainGetOptionSync(key: _kWhitelist).trim();
    if (mounted) {
      setState(() => _whitelist = v.isEmpty ? _kDefaultWhitelist : v);
    }
  }

  void _reloadAcceptIncoming() {
    final v = bind.mainGetOptionSync(key: kOptionDirectServer) == 'Y';
    if (v != _acceptIncoming && mounted) {
      setState(() => _acceptIncoming = v);
    }
  }

  /// Whether the firewall rule exists in the OS. The Rust side records the
  /// outcome of every check / create, and creating it asks for administrator
  /// rights, so a normal launch can legitimately end up with `false`.
  void _reloadFirewallState() {
    final v = bind.mainGetOptionSync(key: _kFirewallState).trim();
    final ok = v.isEmpty ? null : v == 'ok';
    if (ok != _firewallOk && mounted) {
      setState(() => _firewallOk = ok);
    }
  }

  /// The 检测 button: read the rule back and create it when it is missing.
  /// The Rust side does the detection and may raise a UAC prompt, so the call
  /// is async and the button shows a spinner while it runs.
  Future<void> _checkFirewall() async {
    if (_firewallChecking) return;
    setState(() => _firewallChecking = true);
    try {
      final res = await bind.mainCheckDirectIpFirewall();
      _reloadFirewallState();
      if (res == 'created') {
        _toast('防火墙已开放（规则已自动创建）');
      } else if (res == 'ok') {
        _toast('防火墙已开放');
      } else {
        _toast('防火墙未开放，创建失败');
      }
    } catch (e) {
      _toast('检测失败：$e');
    } finally {
      if (mounted) setState(() => _firewallChecking = false);
    }
  }

  /// Controllers this machine has accepted on a direct-IP session.
  void _reloadTrustedPeers() {
    try {
      final raw = bind.mainGetTrustedDirectIpPeers();
      final list = (jsonDecode(raw) as List<dynamic>)
          .map((e) => _TrustedPeer(
                (e as Map<String, dynamic>)['ip']?.toString() ?? '',
                e['id']?.toString() ?? '',
                e['fp']?.toString() ?? '',
              ))
          .where((e) => e.ip.isNotEmpty)
          .toList();
      if (_sameTrusted(list, _trusted)) return;
      if (mounted) setState(() => _trusted = list);
    } catch (_) {}
  }

  static bool _sameTrusted(List<_TrustedPeer> a, List<_TrustedPeer> b) {
    if (a.length != b.length) return false;
    for (var i = 0; i < a.length; i++) {
      if (a[i].ip != b[i].ip || a[i].id != b[i].id || a[i].fp != b[i].fp) {
        return false;
      }
    }
    return true;
  }

  /// Drop the trust for one controller, so its next session goes back through
  /// the accept prompt on this machine.
  Future<void> _revokeTrust(_TrustedPeer p) async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('撤销信任', style: TextStyle(fontSize: 15)),
        content: Text(
          '撤销后，${p.ip} 下次连接本机需要重新点击接受。',
          style: const TextStyle(fontSize: 12.5, height: 1.5),
        ),
        actions: [
          TextButton(
              onPressed: () => Navigator.pop(ctx, false),
              child: const Text('取消')),
          FilledButton(
              style:
                  FilledButton.styleFrom(backgroundColor: Colors.red.shade600),
              onPressed: () => Navigator.pop(ctx, true),
              child: const Text('撤销')),
        ],
      ),
    );
    if (ok != true) return;
    try {
      await bind.mainRevokeDirectIpTrust(ip: p.ip);
      _reloadTrustedPeers();
      _toast('已撤销 ${p.ip} 的信任');
    } catch (e) {
      _toast('撤销失败：$e');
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

  /// Read the switch back from the Rust side. The boot task record is
  /// authoritative, so this also picks up a change made outside this window —
  /// including one this build wrote on an earlier launch.
  void _reloadUnattended() {
    final v = bind.mainGetOptionSync(key: kOptionUnattended) == 'Y';
    if (v != _unattended && mounted) {
      setState(() => _unattended = v);
    }
  }

  /// Turning the switch on registers a task that starts at boot as SYSTEM, so
  /// the call raises an administrator prompt and blocks until it is answered.
  /// The switch stays disabled meanwhile; a declined prompt rolls back.
  Future<void> _setUnattended(bool v) async {
    if (_unattendedBusy) return;
    setState(() {
      _unattended = v;
      _unattendedBusy = true;
    });
    try {
      await bind.mainSetOption(key: kOptionUnattended, value: v ? 'Y' : 'N');
      _toast(v ? '已开启无人值守，开机即启动，无需登录' : '已关闭无人值守');
    } catch (e) {
      setState(() => _unattended = !v);
      _toast('无人值守设置失败：$e');
    } finally {
      if (mounted) setState(() => _unattendedBusy = false);
    }
  }

  Future<void> _commitWhitelist() async {
    final v = _wlController.text.trim();
    if (!_validWhitelist(v)) {
      setState(() => _whitelistInvalid = true);
      return;
    }
    try {
      // Enforced in process only; the OS firewall is never touched, so this
      // cannot fail for want of administrator rights.
      await bind.mainSetDirectIpWhitelist(v: v);
      setState(() {
        _whitelist = v;
        _whitelistInvalid = false;
        _editingWhitelist = false;
      });
      _toast('允许网段已更新为 $v');
    } catch (e) {
      setState(() => _whitelistInvalid = true);
      _toast('允许网段未生效：$e');
    }
  }

  void _connectTo(String ip) {
    final v = ip.trim();
    if (!_isIpv4(v)) {
      _toast('请输入合法的被控端 IP');
      return;
    }
    _ipController.text = v;
    // The Rust side records the outbound session only once the TCP dial
    // succeeds, so the row cannot appear synchronously. Refresh right away and
    // again shortly after, on top of the 2s poll.
    _reloadRecent();
    _recentBurst?.cancel();
    _recentBurst = Timer(const Duration(milliseconds: 600), () {
      if (mounted) _reloadRecent();
    });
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
                      _buildRightColumn(),
                    ],
                  );
                }
                // Both columns flex with the window. A fixed left column gave
                // the address card a width that never grew, so a long adapter
                // name wrapped the address while the right column sat half
                // empty. The right column holds rows that are mostly short
                // labels and buttons, so it takes the smaller share.
                return Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Expanded(flex: 5, child: _buildLeftColumn()),
                    const SizedBox(width: 16),
                    Expanded(flex: 6, child: _buildRightColumn()),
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

  /// Right column: trusted controllers first, recent connections below.
  Widget _buildRightColumn() {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        _buildTrustedCard(),
        const SizedBox(height: 14),
        _buildRecentCard(),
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
            BoxShadow(
                color: Color(0x0A142032), blurRadius: 2, offset: Offset(0, 1))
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
                      fontSize: 10,
                      fontWeight: FontWeight.w600,
                      color: _kBlue)),
            ),
        ],
      );

  /// An address with its adapter name in small grey text underneath.
  ///
  /// With several NICs the address alone does not tell a user which network a
  /// peer has to be on, so the adapter it belongs to is always shown. The name
  /// goes below rather than beside: a controller name like "Realtek PCIe 2.5GbE
  /// Family Controller" is far wider than an address, and putting the two on
  /// one line squeezes the address until it wraps mid-number.
  Widget _ipWithLabel(_LocalIp e, {required bool big}) {
    final ip = Text(e.ip,
        maxLines: 1,
        softWrap: false,
        overflow: TextOverflow.ellipsis,
        style: TextStyle(
            fontSize: big ? 26 : 12.5,
            fontWeight: big ? FontWeight.w600 : FontWeight.w500,
            color: big ? _kInk : _kInk,
            letterSpacing: big ? -0.5 : 0));
    if (e.label.isEmpty) return ip;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      mainAxisSize: MainAxisSize.min,
      children: [
        ip,
        const SizedBox(height: 2),
        Text(e.label,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: const TextStyle(fontSize: 11, color: _kMuted)),
      ],
    );
  }

  /// Re-enumerate the local addresses now instead of waiting for the tick.
  Widget _refreshIpButton() {
    return SizedBox(
      height: 24,
      child: TextButton(
        onPressed: _ipRefreshing ? null : _refreshLocalIps,
        style: TextButton.styleFrom(
          padding: const EdgeInsets.symmetric(horizontal: 8),
          minimumSize: Size.zero,
          tapTargetSize: MaterialTapTargetSize.shrinkWrap,
        ),
        child: Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            if (_ipRefreshing)
              const SizedBox(
                width: 11,
                height: 11,
                child: CircularProgressIndicator(strokeWidth: 1.6),
              )
            else
              const Icon(Icons.refresh, size: 13, color: _kBlue),
            const SizedBox(width: 5),
            Text(_ipRefreshing ? '检测中' : '重新检测',
                style: const TextStyle(fontSize: 11.5, color: _kBlue)),
          ],
        ),
      ),
    );
  }

  Widget _buildLocalIpCard() {
    final main = _localIps.isEmpty ? null : _localIps.first;
    final others = _localIps.length > 1 ? _localIps.sublist(1) : <_LocalIp>[];
    return _card(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            crossAxisAlignment: CrossAxisAlignment.center,
            children: [
              const Text('本机地址',
                  style: TextStyle(
                      fontSize: 13, fontWeight: FontWeight.w600, color: _kInk)),
              _refreshIpButton(),
            ],
          ),
          const SizedBox(height: 12),
          if (main == null)
            const Text('未检测到 IPv4',
                style: TextStyle(
                    fontSize: 26,
                    fontWeight: FontWeight.w600,
                    color: _kMuted,
                    letterSpacing: -0.5))
          else
            SizedBox(
                width: double.infinity, child: _ipWithLabel(main, big: true)),
          if (others.isNotEmpty)
            Padding(
              padding: const EdgeInsets.only(top: 10),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  for (final e in others)
                    Padding(
                      padding: const EdgeInsets.only(bottom: 7),
                      child: Row(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          const Padding(
                            padding: EdgeInsets.only(top: 6),
                            child: CircleAvatar(
                                radius: 2.5,
                                backgroundColor: Color(0xFFC8CCD5)),
                          ),
                          const SizedBox(width: 6),
                          Expanded(child: _ipWithLabel(e, big: false)),
                        ],
                      ),
                    ),
                ],
              ),
            ),
          const SizedBox(height: 14),
          Container(
            padding: const EdgeInsets.only(top: 13),
            decoration: const BoxDecoration(
                border: Border(top: BorderSide(color: Color(0xFFF0F1F4)))),
            child: Column(
              children: [
                Row(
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
                      const Text('允许接入',
                          style: TextStyle(fontSize: 11.5, color: _kLabel)),
                      const SizedBox(width: 6),
                      SizedBox(
                        height: 22,
                        child: Switch(
                          value: _acceptIncoming,
                          onChanged: _setAcceptIncoming,
                          materialTapTargetSize:
                              MaterialTapTargetSize.shrinkWrap,
                        ),
                      ),
                    ]),
                  ],
                ),
                const SizedBox(height: 6),
                // Unattended: start at boot as SYSTEM, so a controller can
                // reach this machine while it sits at the login screen with
                // nobody at the keyboard. Grouped with 允许接入 because both
                // answer the same question — can this machine be reached —
                // from different angles, and a user looking for one will find
                // the other.
                Row(
                  mainAxisAlignment: MainAxisAlignment.spaceBetween,
                  children: [
                    Row(children: [
                      CircleAvatar(
                          radius: 4,
                          backgroundColor: _unattended
                              ? const Color(0xFF32BEA6)
                              : const Color(0xFFC9CDD6)),
                      const SizedBox(width: 7),
                      Text(_unattended ? '已开机自启' : '未开机自启',
                          style: const TextStyle(
                              fontSize: 12,
                              fontWeight: FontWeight.w600,
                              color: _kMuted)),
                    ]),
                    Row(children: [
                      const Text('无人值守',
                          style: TextStyle(fontSize: 11.5, color: _kLabel)),
                      const SizedBox(width: 6),
                      SizedBox(
                        height: 22,
                        child: Switch(
                          value: _unattended,
                          onChanged: _unattendedBusy ? null : _setUnattended,
                          // Green when on, matching the status dot. The
                          // switch above stays on the theme colour, so this
                          // one is told apart from it at a glance.
                          activeColor: const Color(0xFF32BEA6),
                          activeTrackColor: const Color(0xFF9FE3D6),
                          materialTapTargetSize:
                              MaterialTapTargetSize.shrinkWrap,
                        ),
                      ),
                    ]),
                  ],
                ),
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
                    hintStyle:
                        const TextStyle(fontSize: 13, color: Color(0xFFB4B9C4)),
                    contentPadding:
                        const EdgeInsets.symmetric(horizontal: 11, vertical: 9),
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
                    shape: RoundedRectangleBorder(
                        borderRadius: BorderRadius.circular(6))),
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
    return _card(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          _cardTitle('连接安全'),
          const SizedBox(height: 6),
          _secRow(Icons.lock_outline, '传输加密', '已加密'),
          _secRow(Icons.shield_outlined, '本机指纹',
              _localFingerprint.isEmpty ? '未生成' : _localFingerprint,
              mono: _localFingerprint.isNotEmpty),
          _buildWhitelistRow(),
        ],
      ),
    );
  }

  // The SAS helper lets a controller send Ctrl + Alt + Del here. Windows only
  // accepts that from an SCM-registered service, so this small helper is
  // installed separately while the application itself stays portable.
  void _reloadSasService() {
    final installed = bind.mainSasServiceStatus();
    if (mounted) setState(() => _sasInstalled = installed);
  }

  Future<void> _changeSasService(bool install) async {
    if (_sasBusy) return;
    setState(() {
      _sasBusy = true;
    });
    // The Rust side only queues the work: the UAC prompt and the service
    // registration take seconds and would freeze this isolate if awaited
    // synchronously. Poll until the background task reports it is done.
    final startError =
        install ? bind.mainInstallSasService() : bind.mainUninstallSasService();
    if (startError.isNotEmpty) {
      if (!mounted) return;
      setState(() => _sasBusy = false);
      _toast('操作失败：$startError');
      return;
    }
    while (bind.mainSasServiceBusy()) {
      await Future.delayed(const Duration(milliseconds: 150));
      if (!mounted) return;
    }
    final error = bind.mainSasServiceTaskError();
    if (error.isNotEmpty) {
      if (!mounted) return;
      setState(() {
        _sasBusy = false;
        _sasInstalled = bind.mainSasServiceStatus();
      });
      _toast('操作失败：$error');
      return;
    }
    // The task is done, but SCM may not reflect the new state for a moment
    // yet. Wait for it so the badge and the toast never disagree.
    for (var i = 0; i < 20; i++) {
      if (bind.mainSasServiceStatus() == install) break;
      await Future.delayed(const Duration(milliseconds: 150));
      if (!mounted) return;
    }
    setState(() {
      _sasBusy = false;
      _sasInstalled = bind.mainSasServiceStatus();
    });
    _toast(install ? '增强服务已安装' : '增强服务已卸载');
  }

  /// Controlled side: every controller this machine has accepted, each with a
  /// revoke action. Without this card a controller stays trusted forever.
  Widget _buildTrustedCard() {
    return _card(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          _cardTitle('已信任的主控端',
              badge: _trusted.isEmpty ? null : '${_trusted.length}'),
          const SizedBox(height: 6),
          if (_trusted.isEmpty)
            const Padding(
              padding: EdgeInsets.symmetric(vertical: 12),
              child: Text('暂无。接受过一次的主控端会出现在这里，可随时撤销。',
                  style:
                      TextStyle(fontSize: 11.5, color: _kMuted, height: 1.5)),
            )
          else
            ..._trusted.map((p) => _trustedRow(p)),
        ],
      ),
    );
  }

  /// Same shape as a recent-connection row: address and fingerprint on the
  /// title line, the rest underneath. The fingerprint of the long-term key this
  /// controller signed with is what actually identifies the machine; the id it
  /// reports about itself is only a label, so it sits on the second line.
  Widget _trustedRow(_TrustedPeer p) {
    final pinned = p.fp.isNotEmpty;
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 7),
      child: Row(children: [
        const Icon(Icons.verified_user_outlined,
            size: 15, color: Color(0xFF32BEA6)),
        const SizedBox(width: 9),
        Expanded(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(children: [
                Flexible(
                  child: Text(p.ip,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                          fontSize: 12.5,
                          fontWeight: FontWeight.w600,
                          color: _kInk)),
                ),
                const SizedBox(width: 6),
                Flexible(
                    child: _fpChip(pinned ? p.fp : '未记录指纹', pinned: pinned)),
              ]),
              if (p.id.isNotEmpty) ...[
                const SizedBox(height: 3),
                Text('ID ${p.id}',
                    style: const TextStyle(fontSize: 10.5, color: _kMuted)),
              ],
            ],
          ),
        ),
        TextButton(
          onPressed: () => _revokeTrust(p),
          style: TextButton.styleFrom(
            foregroundColor: Colors.red.shade600,
            padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
            minimumSize: const Size(0, 0),
            tapTargetSize: MaterialTapTargetSize.shrinkWrap,
          ),
          child: const Text('撤销', style: TextStyle(fontSize: 11.5)),
        ),
      ]),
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
              child: Text(k,
                  style: const TextStyle(fontSize: 11.5, color: _kLabel))),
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
            child:
                Text('允许网段', style: TextStyle(fontSize: 11.5, color: _kLabel))),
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
                contentPadding:
                    const EdgeInsets.symmetric(horizontal: 7, vertical: 6),
                isDense: true,
                enabledBorder: OutlineInputBorder(
                    borderRadius: BorderRadius.circular(4),
                    borderSide: BorderSide(
                        color: _whitelistInvalid
                            ? Colors.red
                            : const Color(0xFFDFE3EA))),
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

  Widget _buildRecentCard() {
    return _card(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: [
              const Text('最近的连接',
                  style: TextStyle(
                      fontSize: 12,
                      fontWeight: FontWeight.w600,
                      color: _kLabel,
                      letterSpacing: 0.3)),
              if (_recent.isNotEmpty)
                InkWell(
                  onTap: _clearRecent,
                  borderRadius: BorderRadius.circular(5),
                  child: Container(
                    padding:
                        const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
                    decoration: BoxDecoration(
                        color: const Color(0xFFF0F5FC),
                        border: Border.all(color: const Color(0xFFDCE7F5)),
                        borderRadius: BorderRadius.circular(5)),
                    child: const Text('清空',
                        style: TextStyle(fontSize: 11, color: _kBlue)),
                  ),
                ),
            ],
          ),
          const SizedBox(height: 10),
          if (_recent.isNotEmpty) ..._recent.map((e) => _recentRow(e)),
        ],
      ),
    );
  }

  Widget _recentRow(_RecentEntry e) {
    final pinned = e.fp.isNotEmpty;
    final incoming = e.dir == _Dir.incoming;
    final probe = _probes[e.ip];
    final version = (probe != null && probe.online) ? probe.version : '';
    return RepaintBoundary(
        child: InkWell(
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
          _probeDot(e.ip),
          const SizedBox(width: 9),
          Icon(incoming ? Icons.call_received : Icons.call_made,
              size: 17, color: const Color(0xFF7A8494)),
          const SizedBox(width: 10),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(children: [
                  Flexible(
                    child: Text(e.ip,
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(
                            fontSize: 13,
                            fontWeight: FontWeight.w600,
                            color: _kInk)),
                  ),
                  const SizedBox(width: 6),
                  // The peer's fingerprint, right after the address, so the row
                  // says which machine this was even if the IP was reassigned.
                  Flexible(
                      child: _fpChip(pinned ? e.fp : '未记录指纹', pinned: pinned)),
                ]),
                const SizedBox(height: 3),
                // Direction belongs to the session, not to the address, so it
                // sits after the time on the second line.
                Row(children: [
                  Text(_recentSubtitle(e),
                      style: const TextStyle(fontSize: 10.5, color: _kMuted)),
                  const SizedBox(width: 6),
                  _dirBadge(incoming),
                  if (version.isNotEmpty) ...[
                    const SizedBox(width: 6),
                    _versionChip(version),
                  ],
                ]),
              ],
            ),
          ),
          IconButton(
            icon: const Icon(Icons.close, size: 14, color: Color(0xFFB4B9C4)),
            onPressed: () => _removeRecentEntry(e),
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

  /// The peer's fingerprint as a small tag, so it reads as an identifier
  /// attached to the address rather than as more address text. An unrecorded
  /// fingerprint gets the same frame in a quieter colour, so the row keeps its
  /// shape and the gap is still obvious.
  Widget _fpChip(String fp, {required bool pinned}) => Container(
        padding: const EdgeInsets.symmetric(horizontal: 5, vertical: 1.5),
        decoration: BoxDecoration(
          color: pinned ? const Color(0xFFF4F6FA) : const Color(0xFFFAFBFD),
          border: Border.all(
              color:
                  pinned ? const Color(0xFFE3E8F0) : const Color(0xFFEEF0F4)),
          borderRadius: BorderRadius.circular(3),
        ),
        child: Text(fp,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: TextStyle(
                fontSize: 10.5,
                fontFamily: pinned ? 'monospace' : null,
                color: pinned ? _kLabel : _kMuted)),
      );

  /// Outbound is the neutral blue; inbound is amber, so a session that came to
  /// this machine is obvious at a glance.
  Widget _dirBadge(bool incoming) => Container(
        padding: const EdgeInsets.symmetric(horizontal: 5, vertical: 1.5),
        decoration: BoxDecoration(
          color: incoming ? const Color(0xFFFFF4E0) : const Color(0xFFE8F2FF),
          border: Border.all(
              color:
                  incoming ? const Color(0xFFF5D9A6) : const Color(0xFFCFE2FB)),
          borderRadius: BorderRadius.circular(3),
        ),
        child: Text(incoming ? '呼入' : '呼出',
            style: TextStyle(
                fontSize: 10,
                fontWeight: FontWeight.w600,
                color: incoming ? const Color(0xFFB26A00) : _kBlue)),
      );

  /// "3 分钟前" — the fingerprint and its pin state are on the title row now.
  static String _recentSubtitle(_RecentEntry e) => _relativeTime(e.ts);

  static String _relativeTime(int ts) {
    if (ts <= 0) return '';
    final d = DateTime.now().millisecondsSinceEpoch - ts;
    if (d < 0) return '';
    if (d < 60000) return '刚刚';
    if (d < 3600000) return '${(d / 60000).floor()} 分钟前';
    if (d < 86400000) return '${(d / 3600000).floor()} 小时前';
    if (d < 86400000 * 30) return '${(d / 86400000).floor()} 天前';
    return '一个月前';
  }

  Widget _buildStatusBar() {
    // The firewall rule only has to let the fixed port in — it is open to every
    // source and never follows the allowed segment, which is enforced in
    // process. What is shown is whether that rule exists in the OS.
    final bool open = _firewallOk == true;
    final Color fwColor =
        open ? const Color(0xFF2EAF6B) : const Color(0xFFB26A00);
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
        Icon(open ? Icons.shield : Icons.shield_outlined,
            size: 12, color: fwColor),
        const SizedBox(width: 5),
        Text(open ? '防火墙已开放' : '防火墙未开放',
            style: const TextStyle(fontSize: 10.5, color: _kMuted)),
        const SizedBox(width: 6),
        _firewallChecking
            ? const SizedBox(
                width: 11,
                height: 11,
                child: CircularProgressIndicator(strokeWidth: 1.5))
            : InkWell(
                onTap: _checkFirewall,
                borderRadius: BorderRadius.circular(4),
                child: const Padding(
                  padding: EdgeInsets.symmetric(horizontal: 5, vertical: 3),
                  child: Text('检测',
                      style: TextStyle(fontSize: 10.5, color: _kBlue)),
                ),
              ),
        const SizedBox(width: 18),
        // The Ctrl + Alt + Del helper service, same inline treatment as the
        // firewall row above: an icon, a short status, and a one-click action.
        Icon(
            _sasInstalled ? Icons.extension : Icons.extension_outlined,
            size: 12,
            color: _sasInstalled
                ? const Color(0xFF2EAF6B)
                : const Color(0xFFB26A00)),
        const SizedBox(width: 5),
        Text(_sasInstalled ? '增强服务已安装' : '增强服务未安装',
            style: const TextStyle(fontSize: 10.5, color: _kMuted)),
        const SizedBox(width: 6),
        _sasBusy
            ? const SizedBox(
                width: 11,
                height: 11,
                child: CircularProgressIndicator(strokeWidth: 1.5))
            : InkWell(
                onTap: () => _changeSasService(!_sasInstalled),
                borderRadius: BorderRadius.circular(4),
                child: Padding(
                  padding:
                      const EdgeInsets.symmetric(horizontal: 5, vertical: 3),
                  child: Text(_sasInstalled ? '卸载' : '安装',
                      style: const TextStyle(
                          fontSize: 10.5, color: _kBlue)),
                ),
              ),
        const Spacer(),
        RichText(
          text: TextSpan(
            style: const TextStyle(fontSize: 10.5, color: _kMuted),
            children: [
              TextSpan(
                  text: 'Version $_appVersion',
                  style: const TextStyle(
                      fontWeight: FontWeight.w700, color: _kLabel)),
              const TextSpan(text: ' 基于 RustDesk 1.5.5 构建'),
            ],
          ),
        ),
      ]),
    );
  }
}

/// Which side started the session.
enum _Dir { outgoing, incoming }

/// One entry of the recent-connections list. `ts` is milliseconds since epoch,
/// One local address and the adapter that carries it.
///
/// `label` is the adapter's friendly name ("以太网", "WLAN"), empty when the
/// OS reports none.
class _LocalIp {
  final String ip;
  final String label;
  const _LocalIp({required this.ip, required this.label});
}

/// 0 when unknown (migrated from the legacy address book). `fp` is the peer's
/// pinned fingerprint, empty when none was ever recorded for that address.
class _RecentEntry {
  final String ip;
  final int ts;
  final _Dir dir;
  final String fp;
  _RecentEntry(this.ip, this.ts, this.dir, this.fp);
}

/// What one probe learned about an address. `version` is empty when the peer
/// answered without a token this build understands.
class _ProbeResult {
  final bool online;
  final bool accept;
  final String version;
  const _ProbeResult({
    required this.online,
    required this.accept,
    required this.version,
  });

  /// No answer: timed out, malformed, or an address that cannot be reached.
  static const _ProbeResult noAnswer =
      _ProbeResult(online: false, accept: false, version: '');
}

/// A controller this machine accepted on a direct-IP session. `fp` is the
/// fingerprint of the long-term key it signed with; `id` is what it reported
/// about itself.
class _TrustedPeer {
  final String ip;
  final String id;
  final String fp;
  _TrustedPeer(this.ip, this.id, this.fp);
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

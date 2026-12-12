import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';
import 'package:archive/archive_io.dart';

class AnalyzeParams {
  final String path;
  final int mode; // 0 = تطبيق, 1 = لعبة
  const AnalyzeParams(this.path, this.mode);
}

class Finding {
  final String cat, kind, text, dex;
  final int prob;
  const Finding(this.cat, this.kind, this.text, this.prob, this.dex);
  int get level => prob >= 75 ? 2 : (prob >= 50 ? 1 : 0);
}

class Report {
  final String fileName;
  final int sizeBytes, dexCount, methods, strings, high, total;
  final List<Finding> findings;
  final String? error;
  const Report(this.fileName, this.sizeBytes, this.dexCount, this.methods,
      this.strings, this.high, this.total, this.findings,
      [this.error]);
  factory Report.failed(String msg) =>
      Report('', 0, 0, 0, 0, 0, 0, const [], msg);
}

class _Rule {
  final String cat, key, scope; // scope: c=كلاس، n=دالة/نص، s=نص فقط
  final int w, mode; // mode: 0 الكل، 1 تطبيق، 2 لعبة
  const _Rule(this.cat, this.key, this.w, this.scope, [this.mode = 0]);
}

class _Hit {
  final String cat;
  final int prob;
  const _Hit(this.cat, this.prob);
}

const _rules = <_Rule>[
  // اشتراكات وفوترة
  _Rule('sub', 'com/android/billingclient', 70, 'c'),
  _Rule('sub', 'com/revenuecat', 72, 'c'),
  _Rule('sub', 'com/android/vending/billing', 65, 'c'),
  _Rule('sub', 'com/amazon/device/iap', 60, 'c'),
  _Rule('sub', 'launchbillingflow', 88, 'n'),
  _Rule('sub', 'querypurchases', 82, 'n'),
  _Rule('sub', 'acknowledgepurchase', 76, 'n'),
  _Rule('sub', '=ispremium', 92, 'n'),
  _Rule('sub', '=ispro', 85, 'n'),
  _Rule('sub', '=isvip', 88, 'n'),
  _Rule('sub', '=issubscribed', 90, 'n'),
  _Rule('sub', 'hassubscription', 90, 'n'),
  _Rule('sub', 'issubscriber', 88, 'n'),
  _Rule('sub', 'ispurchased', 86, 'n'),
  _Rule('sub', 'haspremium', 88, 'n'),
  _Rule('sub', 'isprouser', 88, 'n'),
  _Rule('sub', 'isadfree', 80, 'n'),
  _Rule('sub', 'removeads', 78, 'n'),
  _Rule('sub', 'subscription', 60, 'n'),
  _Rule('sub', 'entitlement', 62, 'n'),
  _Rule('sub', 'inapp', 50, 'n'),
  _Rule('sub', 'premium', 45, 'n'),
  _Rule('sub', 'purchase', 40, 'n'),
  _Rule('sub', 'unlock', 36, 'n'),
  _Rule('sub', 'trial', 36, 'n'),
  _Rule('sub', 'consumepurchase', 72, 'n', 2),
  _Rule('sub', 'isunlocked', 58, 'n', 2),
  _Rule('sub', 'removeadspurchase', 80, 'n', 1),
  // ترخيص
  _Rule('lic', 'com/google/android/vending/licensing', 80, 'c'),
  _Rule('lic', 'licensechecker', 85, 'n'),
  _Rule('lic', 'checklicense', 85, 'n'),
  _Rule('lic', '=islicensed', 88, 'n'),
  _Rule('lic', 'licensevalidator', 82, 'n'),
  _Rule('lic', 'licensekey', 65, 'n'),
  _Rule('lic', 'verifysignature', 55, 'n'),
  _Rule('lic', 'license', 36, 'n'),
  // أسرار ومفاتيح
  _Rule('sec', 'client_secret', 78, 's'),
  _Rule('sec', 'private_key', 70, 's'),
  _Rule('sec', 'access_token', 60, 's'),
  _Rule('sec', 'auth_token', 60, 's'),
  _Rule('sec', 'api_key', 55, 's'),
  _Rule('sec', 'apikey', 55, 's'),
  _Rule('sec', 'api-key', 55, 's'),
  _Rule('sec', 'firebaseio.com', 50, 's'),
  _Rule('sec', 'secret', 50, 's'),
  _Rule('sec', 'bearer ', 50, 's'),
  _Rule('sec', 'password', 45, 's'),
  _Rule('sec', 'authorization', 40, 's'),
  // إعلانات
  _Rule('ads', 'com/google/android/gms/ads', 55, 'c'),
  _Rule('ads', 'com/unity3d/ads', 55, 'c'),
  _Rule('ads', 'com/applovin', 55, 'c'),
  _Rule('ads', 'com/facebook/ads', 55, 'c'),
  _Rule('ads', 'com/ironsource', 55, 'c'),
  _Rule('ads', 'com/vungle', 50, 'c'),
  _Rule('ads', 'com/chartboost', 50, 'c'),
  _Rule('ads', 'com/mbridge', 45, 'c'),
  _Rule('ads', 'interstitialad', 55, 'n'),
  _Rule('ads', 'rewardedad', 55, 'n'),
  _Rule('ads', 'loadad', 50, 'n'),
  _Rule('ads', 'admob', 50, 'n'),
  _Rule('ads', 'adview', 45, 'n'),
  // تشفير
  _Rule('cry', 'javax/crypto', 50, 'c'),
  _Rule('cry', 'secretkeyspec', 65, 'n'),
  _Rule('cry', 'messagedigest', 40, 'n'),
  _Rule('cry', 'hmac', 45, 'n'),
  _Rule('cry', 'md5', 40, 'n'),
  _Rule('cry', 'aes/', 55, 's'),
  _Rule('cry', 'rsa/', 50, 's'),
  // حماية وكشف
  _Rule('prot', 'com/scottyab/rootbeer', 80, 'c'),
  _Rule('prot', 'com/google/android/play/core/integrity', 75, 'c'),
  _Rule('prot', 'com/google/android/gms/safetynet', 70, 'c'),
  _Rule('prot', 'isrooted', 80, 'n'),
  _Rule('prot', 'checkroot', 80, 'n'),
  _Rule('prot', 'rootbeer', 75, 'n'),
  _Rule('prot', 'playintegrity', 75, 'n'),
  _Rule('prot', 'isemulator', 72, 'n'),
  _Rule('prot', 'isdebuggerconnected', 70, 'n'),
  _Rule('prot', 'checksignature', 70, 'n'),
  _Rule('prot', 'safetynet', 70, 'n'),
  _Rule('prot', 'frida', 70, 'n'),
  _Rule('prot', 'magisk', 70, 'n'),
  _Rule('prot', 'xposed', 65, 'n'),
  _Rule('prot', 'tamper', 60, 'n'),
  _Rule('prot', '/system/xbin/su', 85, 's'),
  _Rule('prot', '/sbin/su', 80, 's'),
  _Rule('prot', 'de.robv.android.xposed', 75, 's'),
  _Rule('prot', 'test-keys', 65, 's'),
];

final _secretRes = <RegExp>[
  RegExp(r'AIza[0-9A-Za-z_\-]{35}'),
  RegExp(r'AKIA[0-9A-Z]{16}'),
  RegExp(r'sk_live_[0-9a-zA-Z]{20,}'),
  RegExp(r'eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}'),
  RegExp(r'-----BEGIN [A-Z ]*PRIVATE KEY-----'),
];

const _noiseUrls = <String>[
  'schemas.android.com',
  'www.w3.org',
  'xmlpull.org',
  'ns.adobe.com',
  'apache.org/licenses',
  'developer.android.com',
  'www.apple.com/dtds',
  'java.sun.com',
  'xml.org',
];

const _urlSubWords = <String>[
  'subscri',
  'billing',
  'licens',
  'premium',
  'verify',
  'purchase',
  'receipt',
  'activate',
];

_Hit? _match(String t, String scopes, int mode) {
  String? bestCat;
  double best = 0;
  var n = 0;
  for (final r in _rules) {
    if (!scopes.contains(r.scope)) continue;
    final ok =
        r.key.startsWith('=') ? t == r.key.substring(1) : t.contains(r.key);
    if (!ok) continue;
    var w = r.w.toDouble();
    if (r.mode != 0) w = (r.mode == mode + 1) ? w + 8 : w * 0.7;
    if (w > best) {
      best = w;
      bestCat = r.cat;
    }
    n++;
  }
  if (bestCat == null) return null;
  final p = (best + (n - 1) * 4).round();
  if (p < 35) return null;
  return _Hit(bestCat, p > 99 ? 99 : p);
}

void _add(Map<String, Finding> out, String cat, String kind, String text,
    int prob, String dex) {
  final t = text.length > 300 ? '${text.substring(0, 300)}…' : text;
  final k = '$kind|$t';
  final old = out[k];
  if (old == null || old.prob < prob) out[k] = Finding(cat, kind, t, prob, dex);
}

String _pretty(String d) {
  var s = d;
  if (s.startsWith('L')) s = s.substring(1);
  if (s.endsWith(';')) s = s.substring(0, s.length - 1);
  return s.replaceAll('/', '.');
}

void _scanDex(Uint8List b, String dex, int mode, Map<String, Finding> out,
    List<int> counts) {
  if (b.length < 0x70 ||
      b[0] != 0x64 ||
      b[1] != 0x65 ||
      b[2] != 0x78 ||
      b[3] != 0x0A) {
    throw Exception('الملف $dex ليس DEX صالحًا');
  }
  final d = ByteData.sublistView(b);
  int u32(int o) => d.getUint32(o, Endian.little);
  int u16(int o) => d.getUint16(o, Endian.little);
  final strN = u32(0x38), strOff = u32(0x3C);
  final typeN = u32(0x40), typeOff = u32(0x44);
  final methN = u32(0x58), methOff = u32(0x5C);
  if (strOff + strN * 4 > b.length ||
      typeOff + typeN * 4 > b.length ||
      methOff + methN * 8 > b.length) {
    throw Exception('بنية $dex تالفة');
  }
  counts[0] += methN;
  counts[1] += strN;

  String rd(int i) {
    var p = u32(strOff + i * 4);
    if (p >= b.length) return '';
    while (p < b.length && (b[p] & 0x80) != 0) {
      p++;
    }
    p++;
    if (p >= b.length) return '';
    var e = p;
    final lim = p + 2000 < b.length ? p + 2000 : b.length;
    while (e < lim && b[e] != 0) {
      e++;
    }
    return utf8.decode(Uint8List.sublistView(b, p, e), allowMalformed: true);
  }

  final isName = Uint8List(strN);
  final nameHit = <int, _Hit?>{};
  final clsHit = <int, _Hit?>{};
  final clsSeen = <int>{};

  for (var i = 0; i < methN; i++) {
    final o = methOff + i * 8;
    final cIdx = u16(o), nIdx = u32(o + 4);
    if (nIdx >= strN || cIdx >= typeN) continue;
    isName[nIdx] = 1;
    if (!nameHit.containsKey(nIdx)) {
      nameHit[nIdx] = _match(rd(nIdx).toLowerCase(), 'n', mode);
    }
    if (!clsHit.containsKey(cIdx)) {
      final sIdx = u32(typeOff + cIdx * 4);
      clsHit[cIdx] =
          sIdx < strN ? _match(rd(sIdx).toLowerCase(), 'c', mode) : null;
    }
    final nh = nameHit[nIdx];
    final ch = clsHit[cIdx];
    if (nh == null && (ch == null || clsSeen.contains(cIdx))) continue;
    final sIdx = u32(typeOff + cIdx * 4);
    if (sIdx >= strN) continue;
    final cls = _pretty(rd(sIdx));
    if (nh != null) {
      _add(out, nh.cat, 'method', '$cls.${rd(nIdx)}', nh.prob, dex);
    }
    if (ch != null && clsSeen.add(cIdx)) {
      _add(out, ch.cat, 'class', cls, ch.prob, dex);
    }
  }

  for (var i = 0; i < strN; i++) {
    if (isName[i] == 1) continue;
    final s = rd(i);
    if (s.length < 4) continue;
    if ((s.startsWith('L') && s.endsWith(';') && s.contains('/')) ||
        s.startsWith('[')) {
      continue;
    }
    final lower = s.length > 400 ? s.substring(0, 400).toLowerCase() : s.toLowerCase();
    _Hit? best = _match(lower, 'ns', mode);

    if (lower.startsWith('http://') || lower.startsWith('https://')) {
      var noise = false;
      for (final nz in _noiseUrls) {
        if (lower.contains(nz)) {
          noise = true;
          break;
        }
      }
      if (!noise) {
        var p = 40;
        if (lower.contains('api')) p += 12;
        if (lower.startsWith('http://')) p += 10;
        for (final w in _urlSubWords) {
          if (lower.contains(w)) {
            p += 25;
            break;
          }
        }
        if (p > 95) p = 95;
        if (best == null || best.prob < p) best = _Hit('url', p);
      }
    }

    if (s.length >= 20) {
      for (final re in _secretRes) {
        if (re.hasMatch(s)) {
          if (best == null || best.prob < 95) best = const _Hit('sec', 95);
          break;
        }
      }
    }
    if (best != null) _add(out, best.cat, 'string', s, best.prob, dex);
  }
}

Report analyzeApk(AnalyzeParams p) {
  InputFileStream? input;
  try {
    final file = File(p.path);
    if (!file.existsSync()) return Report.failed('الملف غير موجود');
    final size = file.lengthSync();
    input = InputFileStream(p.path);
    Archive archive;
    try {
      archive = ZipDecoder().decodeBuffer(input);
    } catch (_) {
      return Report.failed('الملف ليس APK صالحًا (تعذّر فتح الأرشيف)');
    }
    final re = RegExp(r'^classes\d*\.dex$');
    final dexFiles =
        archive.files.where((f) => f.isFile && re.hasMatch(f.name)).toList()
          ..sort((a, b) => a.name.compareTo(b.name));
    if (dexFiles.isEmpty) {
      return Report.failed('لا يحتوي الملف على أي ملف DEX');
    }
    final out = <String, Finding>{};
    final counts = [0, 0];
    for (final f in dexFiles) {
      final raw = f.content;
      final bytes = raw is Uint8List
          ? raw
          : Uint8List.fromList((raw as List).cast<int>());
      _scanDex(bytes, f.name, p.mode, out, counts);
    }
    final list = out.values.toList()
      ..sort((a, b) {
        final c = b.prob.compareTo(a.prob);
        return c != 0 ? c : a.text.compareTo(b.text);
      });
    final high = list.where((f) => f.level == 2).length;
    final cut = list.length > 4000 ? list.sublist(0, 4000) : list;
    final name = p.path.split(Platform.pathSeparator).last;
    return Report(name, size, dexFiles.length, counts[0], counts[1], high,
        list.length, cut);
  } catch (e) {
    return Report.failed(e.toString().replaceFirst('Exception: ', ''));
  } finally {
    try {
      input?.close();
    } catch (_) {}
  }
}

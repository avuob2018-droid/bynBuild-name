import 'dart:io';
import 'package:file_picker/file_picker.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:path_provider/path_provider.dart';
import 'package:share_plus/share_plus.dart';
import 'analyzer.dart';

const kBg = Color(0xFF05070F);
const kCard = Color(0xFF0B1020);
const kCyan = Color(0xFF00F0FF);
const kPink = Color(0xFFFF2BD6);
const kGreen = Color(0xFF39FF14);
const kYellow = Color(0xFFFFE600);
const kRed = Color(0xFFFF3B6B);

class CatMeta {
  final String label;
  final Color color;
  const CatMeta(this.label, this.color);
}

const cats = <String, CatMeta>{
  'sub': CatMeta('اشتراكات وفوترة', kGreen),
  'lic': CatMeta('ترخيص', kYellow),
  'sec': CatMeta('أسرار ومفاتيح', kRed),
  'url': CatMeta('روابط', kCyan),
  'ads': CatMeta('إعلانات', kPink),
  'cry': CatMeta('تشفير', Color(0xFFB388FF)),
  'prot': CatMeta('حماية وكشف', Color(0xFFFF9100)),
};

const kindLabels = {'method': 'دالة', 'class': 'كلاس', 'string': 'نص'};
const prioLabels = ['منخفضة', 'متوسطة', 'عالية'];

Color prioColor(int l) => l == 2 ? kRed : (l == 1 ? kYellow : const Color(0xFF6B7FA3));

String fmt(int n) {
  final s = n.toString();
  final b = StringBuffer();
  for (var i = 0; i < s.length; i++) {
    if (i > 0 && (s.length - i) % 3 == 0) b.write(',');
    b.write(s[i]);
  }
  return b.toString();
}

String fmtSize(int bytes) {
  if (bytes >= 1048576) return '${(bytes / 1048576).toStringAsFixed(1)} MB';
  return '${(bytes / 1024).toStringAsFixed(0)} KB';
}

void main() => runApp(const GhostApp());

class GhostApp extends StatelessWidget {
  const GhostApp({super.key});
  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'FREE GHOST X',
      debugShowCheckedModeBanner: false,
      theme: ThemeData(
        brightness: Brightness.dark,
        scaffoldBackgroundColor: kBg,
        colorScheme: const ColorScheme.dark(primary: kCyan, secondary: kPink),
        useMaterial3: true,
      ),
      builder: (context, child) =>
          Directionality(textDirection: TextDirection.rtl, child: child!),
      home: const HomePage(),
    );
  }
}

class HomePage extends StatefulWidget {
  const HomePage({super.key});
  @override
  State<HomePage> createState() => _HomePageState();
}

class _HomePageState extends State<HomePage> {
  int mode = 0;
  bool loading = false;
  String? error;
  Report? report;
  String cat = 'all';
  int prio = -1;
  final searchCtl = TextEditingController();

  @override
  void dispose() {
    searchCtl.dispose();
    super.dispose();
  }

  void _snack(String m) {
    ScaffoldMessenger.of(context)
      ..hideCurrentSnackBar()
      ..showSnackBar(SnackBar(content: Text(m), duration: const Duration(seconds: 2)));
  }

  Future<void> _pick() async {
    if (loading) return;
    try {
      final res = await FilePicker.platform.pickFiles(type: FileType.any);
      if (res == null || res.files.isEmpty || res.files.single.path == null) return;
      final path = res.files.single.path!;
      setState(() {
        loading = true;
        error = null;
        report = null;
        cat = 'all';
        prio = -1;
        searchCtl.clear();
      });
      final r = await compute(analyzeApk, AnalyzeParams(path, mode));
      if (!mounted) return;
      setState(() {
        loading = false;
        if (r.error != null) {
          error = r.error;
        } else {
          report = r;
        }
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        loading = false;
        error = 'تعذّر قراءة الملف: $e';
      });
    }
  }

  List<Finding> _filtered() {
    final r = report;
    if (r == null) return const [];
    final q = searchCtl.text.trim().toLowerCase();
    return r.findings
        .where((f) =>
            (cat == 'all' || f.cat == cat) &&
            (prio < 0 || f.level == prio) &&
            (q.isEmpty || f.text.toLowerCase().contains(q)))
        .toList();
  }

  String _line(Finding f) =>
      '[${prioLabels[f.level]} ${f.prob}%] [${cats[f.cat]!.label}] [${kindLabels[f.kind]}] ${f.text}';

  String _reportText(List<Finding> list) {
    final r = report!;
    final b = StringBuffer()
      ..writeln('FREE GHOST X - تقرير تحليل APK')
      ..writeln('الملف: ${r.fileName} (${fmtSize(r.sizeBytes)})')
      ..writeln('DEX: ${r.dexCount} | METHODS: ${r.methods} | STRINGS: ${r.strings} | PRIORITY: ${r.high}')
      ..writeln('عدد النتائج في هذا التقرير: ${list.length}')
      ..writeln('=' * 40);
    for (final f in list) {
      b.writeln(_line(f));
    }
    return b.toString();
  }

  Future<void> _copyAll(List<Finding> list) async {
    if (list.isEmpty) return;
    await Clipboard.setData(ClipboardData(text: list.map(_line).join('\n')));
    _snack('تم نسخ ${list.length} نتيجة');
  }

  Future<void> _export(List<Finding> list) async {
    if (list.isEmpty || report == null) return;
    try {
      final dir = await getTemporaryDirectory();
      final f = File('${dir.path}/ghostx_report.txt');
      await f.writeAsString(_reportText(list));
      await Share.shareXFiles([XFile(f.path)], subject: 'FREE GHOST X - تقرير التحليل');
    } catch (e) {
      _snack('فشل التصدير: $e');
    }
  }

  @override
  Widget build(BuildContext context) {
    final shown = _filtered();
    return Scaffold(
      body: SafeArea(
        child: ListView.builder(
          padding: const EdgeInsets.only(bottom: 24),
          itemCount: 1 + shown.length,
          itemBuilder: (c, i) => i == 0 ? _header(shown) : _card(shown[i - 1]),
        ),
      ),
    );
  }

  Widget _header(List<Finding> shown) {
    final r = report;
    return Padding(
      padding: const EdgeInsets.all(16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          const SizedBox(height: 8),
          Center(
            child: Text(
              'FREE GHOST X',
              style: TextStyle(
                fontSize: 30,
                fontWeight: FontWeight.w900,
                letterSpacing: 3,
                color: kCyan,
                shadows: [Shadow(color: kCyan.withOpacity(.8), blurRadius: 18), Shadow(color: kPink.withOpacity(.6), blurRadius: 32)],
              ),
            ),
          ),
          const SizedBox(height: 4),
          const Center(
            child: Text('مركز تحليل APK • اكتشف ما وراء الأكواد',
                style: TextStyle(color: Colors.white60, fontSize: 13)),
          ),
          const SizedBox(height: 18),
          Row(children: [
            _modeBtn('تطبيق', Icons.apps_rounded, 0),
            const SizedBox(width: 10),
            _modeBtn('لعبة', Icons.sports_esports_rounded, 1),
          ]),
          const SizedBox(height: 14),
          _neonButton(loading ? 'جاري التحليل…' : 'اختر ملف APK', Icons.folder_open_rounded, _pick),
          if (loading) ...[
            const SizedBox(height: 18),
            const Center(child: CircularProgressIndicator(color: kCyan)),
            const SizedBox(height: 8),
            const Center(child: Text('جاري تحليل ملفات DEX…', style: TextStyle(color: Colors.white60))),
          ],
          if (error != null) ...[
            const SizedBox(height: 14),
            Container(
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: kRed.withOpacity(.1),
                borderRadius: BorderRadius.circular(12),
                border: Border.all(color: kRed.withOpacity(.6)),
              ),
              child: Text(error!, style: const TextStyle(color: kRed)),
            ),
          ],
          if (r == null && !loading && error == null) ...[
            const SizedBox(height: 28),
            const Icon(Icons.radar_rounded, size: 64, color: Colors.white24),
            const SizedBox(height: 10),
            const Text(
              'اختر ملف APK ليتم فحص دوال DEX والنصوص واستخراج المؤشرات المهمة مرتبة حسب الأولوية ونسبة الاحتمال.',
              textAlign: TextAlign.center,
              style: TextStyle(color: Colors.white54, height: 1.6),
            ),
          ],
          if (r != null) ...[
            const SizedBox(height: 14),
            Text('${r.fileName}  •  ${fmtSize(r.sizeBytes)}',
                textDirection: TextDirection.ltr,
                textAlign: TextAlign.center,
                style: const TextStyle(color: Colors.white54, fontSize: 12)),
            const SizedBox(height: 10),
            Row(children: [
              _counter('METHODS', fmt(r.methods), kCyan),
              _counter('DEX', fmt(r.dexCount), kPink),
              _counter('PRIORITY', fmt(r.high), kRed),
              _counter('STRINGS', fmt(r.strings), kGreen),
            ]),
            const SizedBox(height: 16),
            _stats(r),
            const SizedBox(height: 16),
            TextField(
              controller: searchCtl,
              onChanged: (_) => setState(() {}),
              decoration: InputDecoration(
                hintText: 'ابحث في النتائج…',
                prefixIcon: const Icon(Icons.search_rounded, color: kCyan),
                suffixIcon: searchCtl.text.isEmpty
                    ? null
                    : IconButton(
                        icon: const Icon(Icons.close_rounded),
                        onPressed: () => setState(() => searchCtl.clear()),
                      ),
                filled: true,
                fillColor: kCard,
                border: OutlineInputBorder(borderRadius: BorderRadius.circular(14), borderSide: const BorderSide(color: kCyan)),
                enabledBorder: OutlineInputBorder(borderRadius: BorderRadius.circular(14), borderSide: BorderSide(color: kCyan.withOpacity(.4))),
                focusedBorder: OutlineInputBorder(borderRadius: BorderRadius.circular(14), borderSide: const BorderSide(color: kCyan, width: 1.5)),
              ),
            ),
            const SizedBox(height: 10),
            SingleChildScrollView(
              scrollDirection: Axis.horizontal,
              child: Row(children: [
                _chip('الكل', cat == 'all', kCyan, () => setState(() => cat = 'all')),
                for (final e in cats.entries)
                  _chip(e.value.label, cat == e.key, e.value.color, () => setState(() => cat = e.key)),
              ]),
            ),
            const SizedBox(height: 8),
            SingleChildScrollView(
              scrollDirection: Axis.horizontal,
              child: Row(children: [
                _chip('كل الأولويات', prio < 0, Colors.white70, () => setState(() => prio = -1)),
                for (var l = 2; l >= 0; l--)
                  _chip('أولوية ${prioLabels[l]}', prio == l, prioColor(l), () => setState(() => prio = l)),
              ]),
            ),
            const SizedBox(height: 12),
            Row(children: [
              Expanded(child: _smallBtn('نسخ النتائج', Icons.copy_all_rounded, () => _copyAll(shown))),
              const SizedBox(width: 10),
              Expanded(child: _smallBtn('تصدير تقرير', Icons.ios_share_rounded, () => _export(shown))),
            ]),
            const SizedBox(height: 10),
            Text(
              'النتائج المعروضة: ${fmt(shown.length)}'
              '${r.total > r.findings.length ? '  (أعلى ${fmt(r.findings.length)} من أصل ${fmt(r.total)})' : ''}',
              style: const TextStyle(color: Colors.white54, fontSize: 12),
            ),
            if (shown.isEmpty)
              const Padding(
                padding: EdgeInsets.only(top: 24),
                child: Center(child: Text('لا توجد نتائج مطابقة', style: TextStyle(color: Colors.white38))),
              ),
          ],
        ],
      ),
    );
  }

  Widget _modeBtn(String label, IconData icon, int m) {
    final sel = mode == m;
    return Expanded(
      child: GestureDetector(
        onTap: loading ? null : () => setState(() => mode = m),
        child: AnimatedContainer(
          duration: const Duration(milliseconds: 200),
          padding: const EdgeInsets.symmetric(vertical: 12),
          decoration: BoxDecoration(
            color: sel ? kCyan.withOpacity(.15) : kCard,
            borderRadius: BorderRadius.circular(14),
            border: Border.all(color: sel ? kCyan : Colors.white12),
            boxShadow: sel ? [BoxShadow(color: kCyan.withOpacity(.3), blurRadius: 14)] : null,
          ),
          child: Row(mainAxisAlignment: MainAxisAlignment.center, children: [
            Icon(icon, size: 20, color: sel ? kCyan : Colors.white54),
            const SizedBox(width: 8),
            Text(label, style: TextStyle(fontWeight: FontWeight.w700, color: sel ? kCyan : Colors.white54)),
          ]),
        ),
      ),
    );
  }

  Widget _neonButton(String label, IconData icon, VoidCallback onTap) {
    return Container(
      decoration: BoxDecoration(
        borderRadius: BorderRadius.circular(16),
        gradient: const LinearGradient(colors: [kCyan, kPink]),
        boxShadow: [BoxShadow(color: kCyan.withOpacity(.4), blurRadius: 20)],
      ),
      child: Material(
        color: Colors.transparent,
        child: InkWell(
          borderRadius: BorderRadius.circular(16),
          onTap: onTap,
          child: Padding(
            padding: const EdgeInsets.symmetric(vertical: 16),
            child: Row(mainAxisAlignment: MainAxisAlignment.center, children: [
              Icon(icon, color: kBg),
              const SizedBox(width: 10),
              Text(label, style: const TextStyle(color: kBg, fontSize: 16, fontWeight: FontWeight.w900)),
            ]),
          ),
        ),
      ),
    );
  }

  Widget _smallBtn(String label, IconData icon, VoidCallback onTap) {
    return OutlinedButton.icon(
      onPressed: onTap,
      icon: Icon(icon, size: 18),
      label: Text(label),
      style: OutlinedButton.styleFrom(
        foregroundColor: kCyan,
        side: BorderSide(color: kCyan.withOpacity(.6)),
        padding: const EdgeInsets.symmetric(vertical: 12),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(12)),
      ),
    );
  }

  Widget _counter(String label, String value, Color c) {
    return Expanded(
      child: Container(
        margin: const EdgeInsets.symmetric(horizontal: 3),
        padding: const EdgeInsets.symmetric(vertical: 12, horizontal: 4),
        decoration: BoxDecoration(
          color: kCard,
          borderRadius: BorderRadius.circular(14),
          border: Border.all(color: c.withOpacity(.6)),
          boxShadow: [BoxShadow(color: c.withOpacity(.22), blurRadius: 12)],
        ),
        child: Column(children: [
          FittedBox(
            fit: BoxFit.scaleDown,
            child: Text(value, style: TextStyle(color: c, fontSize: 19, fontWeight: FontWeight.w800)),
          ),
          const SizedBox(height: 4),
          Text(label, style: const TextStyle(color: Colors.white54, fontSize: 10, letterSpacing: 1)),
        ]),
      ),
    );
  }

  Widget _stats(Report r) {
    final counts = <String, int>{};
    for (final f in r.findings) {
      counts[f.cat] = (counts[f.cat] ?? 0) + 1;
    }
    final maxV = counts.values.fold<int>(1, (a, b) => b > a ? b : a);
    return Container(
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: kCard,
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: Colors.white12),
      ),
      child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        const Text('إحصائيات التحليل', style: TextStyle(fontWeight: FontWeight.w800, color: kCyan)),
        const SizedBox(height: 10),
        if (counts.isEmpty)
          const Text('لم يتم العثور على مؤشرات.', style: TextStyle(color: Colors.white54)),
        for (final e in cats.entries)
          if ((counts[e.key] ?? 0) > 0)
            Padding(
              padding: const EdgeInsets.only(bottom: 8),
              child: Row(children: [
                SizedBox(width: 110, child: Text(e.value.label, style: const TextStyle(fontSize: 12, color: Colors.white70))),
                Expanded(
                  child: ClipRRect(
                    borderRadius: BorderRadius.circular(6),
                    child: LinearProgressIndicator(
                      value: counts[e.key]! / maxV,
                      minHeight: 8,
                      color: e.value.color,
                      backgroundColor: Colors.white10,
                    ),
                  ),
                ),
                SizedBox(width: 44, child: Text('${counts[e.key]}', textAlign: TextAlign.end, style: TextStyle(color: e.value.color, fontWeight: FontWeight.w700))),
              ]),
            ),
      ]),
    );
  }

  Widget _chip(String label, bool sel, Color c, VoidCallback onTap) {
    return Padding(
      padding: const EdgeInsetsDirectional.only(end: 8),
      child: GestureDetector(
        onTap: onTap,
        child: Container(
          padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 8),
          decoration: BoxDecoration(
            color: sel ? c.withOpacity(.18) : kCard,
            borderRadius: BorderRadius.circular(20),
            border: Border.all(color: sel ? c : Colors.white12),
          ),
          child: Text(label, style: TextStyle(fontSize: 12, fontWeight: FontWeight.w700, color: sel ? c : Colors.white54)),
        ),
      ),
    );
  }

  Widget _tag(String t, Color c) => Container(
        padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
        decoration: BoxDecoration(
          color: c.withOpacity(.15),
          borderRadius: BorderRadius.circular(8),
        ),
        child: Text(t, style: TextStyle(color: c, fontSize: 11, fontWeight: FontWeight.w700)),
      );

  Widget _card(Finding f) {
    final pc = prioColor(f.level);
    final cm = cats[f.cat]!;
    return Container(
      margin: const EdgeInsets.fromLTRB(16, 0, 16, 8),
      padding: const EdgeInsets.fromLTRB(12, 10, 6, 10),
      decoration: BoxDecoration(
        color: kCard,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: pc.withOpacity(.4)),
      ),
      child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        Row(children: [
          _tag(cm.label, cm.color),
          const SizedBox(width: 6),
          _tag(kindLabels[f.kind] ?? f.kind, Colors.white60),
          const SizedBox(width: 6),
          _tag(prioLabels[f.level], pc),
          const Spacer(),
          Text('${f.prob}%', style: TextStyle(color: pc, fontWeight: FontWeight.w900, fontSize: 16)),
        ]),
        const SizedBox(height: 8),
        Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Expanded(
            child: SelectableText(
              f.text,
              textDirection: TextDirection.ltr,
              textAlign: TextAlign.left,
              style: const TextStyle(fontFamily: 'monospace', fontSize: 12.5, color: Colors.white70, height: 1.4),
            ),
          ),
          IconButton(
            visualDensity: VisualDensity.compact,
            icon: const Icon(Icons.copy_rounded, size: 18, color: Colors.white38),
            onPressed: () async {
              await Clipboard.setData(ClipboardData(text: f.text));
              _snack('تم النسخ');
            },
          ),
        ]),
      ]),
    );
  }
}

"""Tests of the anonymous skeletons of the shadow mode (lib/piigate/shadow_skeleton.py and its storage in shadow.py).
Run: uv run --no-project --with-requirements tests/requirements.txt python3 -I tests/test_shadow_skeleton.py (tests/run.sh does it)

The property tests need Hypothesis (tests/requirements.txt) and the file REFUSES to run without it: a skipped property test
would look like a passed one. Everything here is synthetic."""

import json
import os
import re
import shutil
import string
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TESTS_DIR = Path(__file__).resolve().parent
ROOT = TESTS_DIR.parent
sys.path.insert(0, str(ROOT / "lib"))
sys.path.insert(0, str(TESTS_DIR))

TMP = Path(tempfile.mkdtemp(prefix="piigate-skeleton-"))
os.environ["PIIGATE_CONFIG_DIR"] = str(TMP / "config")
os.environ["PIIGATE_DATA_DIR"] = str(TMP / "data")

from piigate import config, gate, shadow, shadow_skeleton as sk, shell  # noqa: E402

try:
    from hypothesis import HealthCheck, given, settings, strategies as st
except ImportError:
    sys.exit("test_shadow_skeleton.py needs hypothesis (tests/requirements.txt; run it through tests/run.sh or uv)")

try:
    shell._shfmt_binary()
    AVAILABLE = True
except shell.ParseError:
    AVAILABLE = False


def skel(command: str) -> str:
    return sk.skeleton(command)[0]


class TestLexer(unittest.TestCase):
    def test_plain_commands(self):
        self.assertEqual(skel("ls -la /home/anna/Documents"), "ls -la <path>")
        self.assertEqual(skel("cat a.txt | grep -rn secret > out.log 2>&1"), "cat <word> | grep -rn <word> > <word> 2>&1")
        self.assertEqual(skel("git commit -m 'fix the thing' && git push origin main"), "git <word> -m <quoted> && git <word> <word> <word>")
        self.assertEqual(skel("sleep 5 &"), "sleep <number> &")

    def test_unknown_programs_are_cmd_and_their_flags_are_not_kept(self):
        self.assertEqual(skel("./deploy.sh --token=abc123 -x prod"), "<cmd> <word> <word> <word>")
        self.assertEqual(skel("mytool --verbose"), "<cmd> <word>")
        self.assertEqual(skel("/opt/acme/bin/run"), "<cmd>")

    def test_flags_only_without_values_and_only_plain_names(self):
        self.assertEqual(skel("grep --ignore-case -rn pat"), "grep --ignore-case -rn <word>")
        self.assertEqual(skel("grep --zqsecretflag pat"), "grep <flag> <word>")
        self.assertEqual(skel("curl --header=X-Key:abc -o out"), "curl --header=<word> -o <word>")
        self.assertEqual(skel("mysql -pHunter2 -uroot"), "mysql <flag> <flag>")  # a value glued to a flag is never kept
        self.assertEqual(skel("gcc -Ilib -Ldir -Dwall -Sdb -dxyz x.c"), "gcc <flag> <flag> <flag> <flag> <flag> <word>")
        self.assertEqual(skel("ls -ssh -ab -secret"), "ls <flag> <flag> <flag>")
        self.assertEqual(skel("tar -xzf a.tgz; rm -rf x; ls -la; ls -I x"), "tar -xzf <word> ; rm -rf <word> ; ls -la ; ls -I <word>")
        self.assertEqual(skel("ls --Some_Weird.Flag --made-up-by-user --all"), "ls <flag> <flag> --all")  # long options: a closed list

    def test_assignments_keep_only_known_names(self):
        self.assertEqual(skel("LANG=C PATH=/x:/y ls"), "LANG=<word> PATH=<path> ls")
        self.assertEqual(skel("CLIENT_ACME_KEY=abc ls"), "<var>=<word> ls")
        self.assertEqual(skel("x=1; echo $x $HOME $client_secret"), "<var>=<number> ; echo $<var> $HOME $<var>")
        self.assertEqual(skel("export SECRET_THING=$(cat k)"), "export <var>=$(cat <word>)")

    def test_substitutions(self):
        self.assertEqual(skel("echo $(date +%s) `whoami` <(sort a) >(tee b)"), "echo $(date <word>) `whoami` <(sort <word>) >(tee <word>)")
        self.assertEqual(skel('echo "a $(cat f) b"'), "echo <quoted>$(cat <word>)<quoted>")
        self.assertEqual(skel("echo $((1+2))"), "echo $(())")
        self.assertEqual(skel("echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo x)))))))").count("<deep>"), 1)

    def test_zsh_constructs(self):
        self.assertEqual(skel("print -l *(.N)"), "print -l *<zsh-qual:.N>")
        self.assertEqual(skel("ls **/*.py(om[1,3])"), "ls **/*<word><zsh-qual:om[]>")
        self.assertEqual(skel("ls (#q.)*"), "ls <zsh-qual:.>*")
        self.assertEqual(skel("ls *(e:'rm secret':)").count("secret"), 0)  # a code qualifier is not a qualifier here
        self.assertEqual(skel("ls *(+myfunc)").count("myfunc"), 0)
        self.assertEqual(skel("diff =(sort a) =(sort b)"), "diff =(sort <word>) =(sort <word>)")
        self.assertEqual(skel("a=(${(f)$(cat list)})"), "<var>=(${(f)<sub>})")
        self.assertEqual(skel("echo ${(j:,:)arr} ${(s:/:)myarr} ${(f)x}"), "echo ${(j)<var>} ${(s)<var>} ${(f)<var>}")
        self.assertEqual(skel("echo ${x:-fallback} ${x//a/b} ${#x} ${HOME}"), "echo ${<var>:-} ${<var>//} ${#<var>} ${HOME}")
        self.assertEqual(skel("echo ${arr[2]} ${arr[@]}"), "echo ${<var>[]} ${<var>[]}")

    def test_zsh_parameter_flags_are_a_table_not_an_alphabet(self):
        self.assertEqual(skel("echo ${(secretxx)x} ${(abcdefgh)x} ${(f)x} ${(kv)h} ${(qq)x}"), "echo ${(<flags>)<var>} ${(<flags>)<var>} ${(f)<var>} ${(kv)<var>} ${(qq)<var>}")
        self.assertEqual(skel("ls *(eAB) *(abcdefgh) *(secret) *(wax)").count("<zsh-qual"), 0)

    def test_ascii_digits_only(self):
        self.assertEqual(skel("echo \u0663>f"), "echo <word> > <word>")  # an Arabic-Indic digit is not a file descriptor
        self.assertEqual(skel("echo 1>&\u0663"), "echo 1> & <cmd>")
        self.assertEqual(skel("ls $\u0663 ${\u0663}"), "ls <word> ${}")
        self.assertEqual(skel("ls -\u0661 \u0661\u0662\u0663"), "ls <flag> <word>")

    def test_hostile_input_is_fast_and_cut_on_a_lexeme(self):
        import time

        for command in ("[" * 20000, "echo " + "[a" * 10000, "a" + "[" * 19000, "${" * 10000, "`a" * 10000, "$(" * 5000, '"$(' * 3000, "ls " + "[a]" * 6000):
            start = time.monotonic()
            s = skel(command)
            self.assertLess(time.monotonic() - start, 0.5, command[:12])
            self.assertTrue(sk.is_clean(s))
        s = skel("$x" * 9000)  # one word of thousands of parts: a marker, not a cut and not an error
        self.assertEqual(s, "<more>")
        for command in ("ls " + "$x$y " * 1000, "echo " + '"$x" ' * 3000, "a " * 5000, "$(" + "echo $x " * 400 + ")"):
            s = skel(command)
            self.assertLessEqual(len(s), sk.MAX_SKELETON)
            self.assertTrue(sk.is_clean(s))
            self.assertTrue(s.endswith("<more>") or "<more>" in s)

    def test_control_flow(self):
        self.assertEqual(skel("for f in *.csv; do wc -l $f; done"), "for <var> in *<word> ; do wc -l $<var> ; done")
        self.assertEqual(skel("while read line; do echo $line; done < in.txt"), "while read <word> ; do echo $<var> ; done < <word>")
        self.assertEqual(skel("if [ -f x ]; then echo yes; fi"), "if [ -f <word> ] ; then echo <word> ; fi")
        self.assertEqual(skel("[[ -n $x && -d y ]] && ls"), "[[ -n $<var> && -d <word> ]] && ls")
        self.assertEqual(skel("case $x in a) echo 1;; *) echo 2;; esac"), "case $<var> in <word> ) echo <number> ;; * ) echo <number> ;; esac")
        self.assertEqual(skel("function build { make; }"), "function <var> { make ; }")
        self.assertEqual(skel("build() { make; }"), "<cmd> () { make ; }")

    def test_wrappers_keep_the_command_after_them(self):
        self.assertEqual(skel("sudo -u bob rm -rf ~/x"), "sudo -u <word> rm -rf <path>")
        self.assertEqual(skel("env A=1 timeout 5 python3 -c 'x'"), "env <var>=<number> timeout <number> python3 -c <quoted>")
        self.assertEqual(skel("xargs -n1 grep foo"), "xargs <flag> grep <word>")

    def test_heredoc_body_is_never_read(self):
        s = skel("cat <<EOF\nname: Jan Kowalski\n$(whoami) 1234\nEOF\necho after")
        self.assertEqual(s, "cat << <heredoc> ; echo <word>")
        self.assertEqual(skel("cat <<-'X' > f\n\tsecret\n\tX\nls"), "cat <<- <heredoc> > <word> ; ls")
        self.assertEqual(skel("cat <<< 'text here'"), "cat <<< <quoted>")
        self.assertEqual(skel("cat <<EOF\nnever closed"), "cat << <heredoc> ;")

    def test_broken_input_does_not_raise_and_stays_clean(self):
        for command in ("echo 'unterminated", 'echo "a $(b', "echo ${x", "echo `x", "))) (((", "case", "for", "a ;; b", "<<", "$", "\\", "(#q", "*(",
                        "\x00\x01 é ę ł", "echo \\\n\\\n", "{ { { {", "a=(b c"):
            with self.subTest(command):
                self.assertTrue(sk.is_clean(skel(command)))

    def test_length_of_an_argument_is_not_visible(self):
        for template in ("cat {}", "echo '{}'", 'echo "x {} y"', "ls {}/sub", "VAR={} cmd", "cmd --opt={}"):
            shapes = {skel(template.format("a" * n)) for n in (1, 5, 40, 3000)}
            self.assertEqual(len(shapes), 1, template)
        self.assertEqual(skel("echo '" + "x y " * 500 + "'"), "echo <quoted>")

    def test_big_input_is_cut(self):
        s = skel("ls a " * 50000)
        self.assertLessEqual(len(s), sk.MAX_SKELETON + 10)
        self.assertTrue(s.endswith("<more>"))

    def test_error_position_only_operators_and_keywords(self):
        self.assertEqual(sk.skeleton("echo a ) b", "1:8: `)` can only be used to close a subshell"), ("echo <word> ) <cmd>", ")"))
        self.assertEqual(sk.skeleton("echo hello world", "1:6: something")[1], "")  # a word: never
        self.assertEqual(sk.skeleton("ls | | cat", "1:6: `|` must be followed by a statement")[1], "|")
        self.assertEqual(sk.skeleton("if x; then", "1:1: `if` must end with fi")[1], "if")
        self.assertEqual(sk.skeleton("echo a\necho b ;; c", "2:8: `;;` can only be used in a case")[1], ";;")
        self.assertEqual(sk.skeleton("ls", "no position here")[1], "")
        self.assertEqual(sk.skeleton("ls", "9:9: beyond the end")[1], "")

    def test_the_check_rejects_anything_outside_the_lists(self):
        self.assertTrue(sk.is_clean("ls -la <path> | grep <word> > <word> 2>&1"))
        for bad in ("ls secret", "cat /home/anna", "echo ${anna_var}", "mytool", "ls --token-abc123x", "ls --made-up", "echo 123456", "ls ł", "<zsh-qual:é>",
                    "ls -ssh", "gcc -Ilib", "echo ${(secretxx)<var>}", "ls *<zsh-qual:secretabcdefgh>", "ls *<zsh-qual:sux>", "echo \u0663>f", "ls -\u0661",
                    "x" * (sk.MAX_SKELETON + 100), None, 5):
            with self.subTest(bad):
                self.assertFalse(sk.is_clean(bad))

    def test_the_lists_are_programs_only(self):
        for name in sk.PROGRAMS | sk.KNOWN_VARS:
            self.assertRegex(name, r"^[\w.:\[-]+$")
        self.assertNotIn("-", sk.PROGRAMS)


class TestProperties(unittest.TestCase):
    if given is not None:
        settings.register_profile("skeleton", max_examples=300, deadline=None, suppress_health_check=[HealthCheck.too_slow])
        settings.load_profile("skeleton")

        WORD = st.text(alphabet=string.ascii_letters + string.digits + "_", min_size=3, max_size=24).map(lambda w: "zq" + w)
        NUMBER = st.text(alphabet=string.digits, min_size=3, max_size=14)
        PATH = st.builds(lambda a, b: f"/home/{a}/{b}", WORD, WORD)
        EMAIL = st.builds(lambda a, b: f"{a}@{b}.example", WORD, WORD)
        TEMPLATES = [
            "cat {p} | grep {w} > {p}", "FOO={w} {w} --{w}={e} -x {n}", 'echo "{w} $({w} {p})" \'{e}\'', "for {w} in {p}/*.{w}(.N); do {w} \"${{{w}:-{w}}}\"; done",
            "cat <<EOF\n{w} {e}\n{n}\nEOF\n{w}", "{w}={w} ssh -p {n} {e} 'ls {p}'", "x=${{(f){w}}}; echo ${{(j:{w}:){w}}} {n}",
            "diff =(sort {p}) <(sort {p}) | {w} --{w} {n}", "sudo -u {w} {w} {p} && {w} {e} || echo {w}", "case {w} in {w}) {w} {n};; esac",
            "{w}() {{ {w} {p}; }}; {w} {e}", "echo {w} `{w} {p}` $(({n}+1)) $'{w}\\n' \"{n}\" \\{w}", "ls {p}/**/*(om[1,{n}]) (#q.){w}*", "VAR_{w}={e} {w} --{w} -{w}",
            "{w} 2>&1 >{p} <{p} <<< {e} >> {p}", "if [ -f {p} ]; then {w} {n}; fi; while read {w}; do echo ${w}; done < {p}",
        ]

        @staticmethod
        def build(template, w, p, e, n):
            return template.format(w=w, p=p, e=e, n=n)

        @settings(max_examples=300, deadline=None, suppress_health_check=[HealthCheck.too_slow])
        @given(st.sampled_from(TEMPLATES), WORD, PATH, EMAIL, NUMBER)
        def test_no_word_of_the_command_reaches_the_skeleton(self, template, w, p, e, n):
            command = self.build(template, w, p, e, n)
            s = skel(command)
            self.assertTrue(sk.is_clean(s), (command, s))
            for secret in (w, p, e, n):
                self.assertNotIn(secret, s)
            lexicon = sk.PROGRAMS | sk.KEYWORDS | sk.KNOWN_VARS | sk.KNOWN_LONG_FLAGS
            for part in (w[2:], e.split("@")[0][2:]):  # the word without the marker may be a word of the lexicon by chance
                if part not in lexicon:
                    self.assertNotIn(part, re.findall(r"[A-Za-z0-9_]+", s))
            self.assertNotIn("zq", s)  # no fragment of any generated word
            self.assertIsNone(re.search(r"\d{3}", s))  # no number

        LETTERS = st.text(alphabet=string.ascii_letters, min_size=2, max_size=10)

        @settings(max_examples=400, deadline=None, suppress_health_check=[HealthCheck.too_slow])
        @given(LETTERS, LETTERS, WORD)
        def test_no_letters_leak_through_flags_qualifiers_or_parameter_flags(self, letters, more, w):
            command = f"grep -{letters} --{more} {w}; gcc -I{letters} -L{more}; echo ${{({letters}){w}}} ${{({more}:x:){w}}}; ls *({letters}) *({more}[1,3]) (#q{letters})*"
            s = skel(command)
            self.assertTrue(sk.is_clean(s), (command, s))
            outside = re.sub(r"<[a-z-]+(?::[^>]*)?>|--?[A-Za-z][A-Za-z-]*", "", s)  # a qualifier may hold letters of its own grammar (checked by is_clean)
            known = sk.PROGRAMS | sk.KEYWORDS | sk.KNOWN_VARS | sk.KNOWN_LONG_FLAGS | sk.KNOWN_PARAM_FLAGS | sk.KNOWN_SHORT_BUNDLES
            for word in (letters, more):
                if word not in known:
                    self.assertNotIn(word, re.findall(r"[A-Za-z]+", outside))  # as a whole word, not as a part of a lexeme
                if word not in sk.KNOWN_SHORT_BUNDLES and word not in sk.KNOWN_LONG_FLAGS:
                    self.assertIsNone(re.search(rf"(?<![A-Za-z0-9_-])-{word}(?![A-Za-z0-9_-])", s))
                if word not in sk.KNOWN_PARAM_FLAGS:
                    self.assertNotIn(f"({word})", s)
            self.assertNotIn(w, s)

        @settings(max_examples=300, deadline=None, suppress_health_check=[HealthCheck.too_slow])
        @given(st.sampled_from(TEMPLATES), st.tuples(WORD, PATH, EMAIL, NUMBER), st.tuples(WORD, PATH, EMAIL, NUMBER))
        def test_the_skeleton_does_not_depend_on_the_words(self, template, a, b):
            self.assertEqual(skel(self.build(template, *a)), skel(self.build(template, *b)))

        @settings(max_examples=300, deadline=None, suppress_health_check=[HealthCheck.too_slow])
        @given(st.lists(st.sampled_from(
            ["ls", "cat", "|", "||", "&&", ";", "&", "(", ")", "{", "}", "$(", "${", "`", "'", '"', "<<", "<<<", ">", "2>&1", "*(", "=(",
             "<(", "\n", " ", "\\", "$", "#", "[", "]", "[[", "for", "do", "case", "in", "--flag", "-x", "A=", "zqSECRETword", "123456"]), max_size=40),
               st.lists(WORD, max_size=3))
        def test_any_soup_gives_a_clean_skeleton(self, pieces, words):
            command = " ".join(pieces + words)
            s, at = sk.skeleton(command)
            self.assertTrue(sk.is_clean(s), (command, s))
            self.assertNotIn("zq", s)
            self.assertNotIn("SECRET", s)
            self.assertNotIn("123456", s)
            self.assertIn(at, ("", *sk.AT_TOKENS))

        @settings(max_examples=200, deadline=None, suppress_health_check=[HealthCheck.too_slow])
        @given(st.text(max_size=400))
        def test_arbitrary_text_never_raises_and_is_clean(self, command):
            s, _ = sk.skeleton(command)
            self.assertTrue(sk.is_clean(s))


@unittest.skipUnless(AVAILABLE, "no pinned shfmt for this platform")
class TestStorage(unittest.TestCase):
    def setUp(self):
        shutil.rmtree(TMP / "data", ignore_errors=True)
        self.root = TMP / "world"
        shutil.rmtree(self.root, ignore_errors=True)
        (self.root / "work").mkdir(parents=True)
        (self.root / "Sensitive-data").mkdir()
        (self.root / "Sensitive-data" / "people.csv").write_text("dummy\n", encoding="utf-8")
        self.cfg = config.load(str(self.root / "work"))
        self.cfg["sources"]["directories"] = [str(self.root / "Sensitive-data")]
        self.cfg["sources"]["only_phi_projects"] = False
        self.cfg["in_project"] = {"sensitive": [], "anonymized": []}
        self.cfg["shell_shadow"] = True
        self.cwd = str(self.root / "work")
        patcher = mock.patch.dict(os.environ, {"SHELL": "/usr/bin/zsh"})
        patcher.start()
        self.addCleanup(patcher.stop)

    def watch(self, command: str) -> None:
        shadow.observe(self.cfg, self.cwd, command, gate.Gate(self.cfg, self.cwd).bash(command), wait=True)

    def items(self) -> list:
        return shadow.read_skeletons()["items"]

    def path(self) -> Path:
        return config.data_dir() / shadow.SKELETON_FILE

    def test_a_difference_and_a_parse_error_are_written_and_a_match_is_not(self):
        marker = "Zmyslowska-44051401458"
        self.watch("ls")  # same-allow
        self.watch("cat ../Sensitive-data/people.csv")  # same-deny
        self.watch(f"(cd ../Sensitive-data); cat {marker}.csv")  # old-deny-new-allow
        self.watch(f'echo "{marker}')  # parse-error
        by_cat = {i["cat"]: i for i in self.items()}
        self.assertEqual(set(by_cat), {"old-deny-new-allow", "parse-error"})
        a = by_cat["old-deny-new-allow"]
        self.assertEqual((a["old"], a["new"], a["cause"], a["skel"]), ("sensitive-dir", "allow", "subshell-cd", "( cd <path> ) ; cat <word>"))
        p = by_cat["parse-error"]
        self.assertEqual((p["old"], p["new"], p["skel"]), ("allow", "syntax-error:zsh", "echo <quoted><unterminated>"))
        raw = self.path().read_text(encoding="utf-8")
        for fragment in (marker, "Sensitive", "people", "44051401458", self.root.name):
            self.assertNotIn(fragment, raw)
        self.assertNotIn(marker, shadow.skeleton_report() + shadow.report())

    def test_counts_dates_and_modes(self):
        for _ in range(3):
            self.watch("(cd ../Sensitive-data); cat people.csv")
        (item,) = self.items()
        self.assertEqual(item["n"], 3)
        self.assertRegex(item["first"], r"^\d{4}-\d{2}-\d{2}$")
        self.assertEqual(item["first"], item["last"])
        self.assertEqual(set(item), {"cat", "old", "new", "cause", "at", "skel", "n", "first", "last"})
        self.assertEqual(self.path().stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.path().parent.stat().st_mode & 0o777, 0o700)
        self.assertEqual(sorted(p.name for p in self.path().parent.iterdir() if ".tmp" in p.name), [])

    def test_the_limit_only_counts_the_skipped(self):
        with mock.patch.object(shadow, "SKELETON_LIMIT", 2):
            for command in ("(cd ../Sensitive-data); cat a", "(cd ../Sensitive-data); cat a b", "(cd ../Sensitive-data) && cat a", "(cd ../Sensitive-data); cat a"):
                self.watch(command)
        data = shadow.read_skeletons()
        self.assertEqual(len(data["items"]), 2)
        self.assertEqual(data["skipped"], 1)  # the third is new and does not fit; the fourth repeats the first (counted there)
        self.assertEqual(sorted(i["n"] for i in data["items"]), [1, 2])

    def test_a_failure_of_the_skeleton_is_counted_and_changes_nothing(self):
        with mock.patch.object(sk, "skeleton", side_effect=RuntimeError("boom")):
            self.watch("(cd ../Sensitive-data); cat people.csv")
        self.assertEqual(self.items(), [])
        self.assertEqual(shadow.read_skeletons()["errors"], 1)
        self.assertEqual(next(iter(shadow.read()["days"].values()))["old-deny-new-allow"], 1)  # the counter is there anyway
        with mock.patch.object(sk, "skeleton", return_value=("ls secretword", "")):  # a skeleton that is not clean is refused
            self.watch("(cd ../Sensitive-data); cat people.csv")
        self.assertEqual(self.items(), [])
        self.assertEqual(shadow.read_skeletons()["errors"], 2)

    def test_a_skeleton_lost_under_a_busy_lock_is_counted(self):
        real = shadow._update
        calls = []

        def busy_once(change, name=shadow.FILE, cleaner=None):
            calls.append(name)
            return False if len(calls) == 1 else real(change, name, cleaner)

        with mock.patch.object(shadow, "_update", busy_once):
            self.assertFalse(shadow.record_skeleton("parse-error", "allow", "other", None, "ls"))
        data = shadow.read_skeletons()
        self.assertEqual((data["lost"], data["items"]), (1, []))
        self.assertIn("lost under a busy lock: 1", shadow.skeleton_report())

    def test_the_decision_does_not_change(self):
        data = {"hook_event_name": "PreToolUse", "cwd": self.cwd, "tool_name": "Bash", "tool_input": {"command": "cat ../Sensitive-data/people.csv"}}
        import hook as hook_module

        (TMP / "cfgsk").mkdir(exist_ok=True)
        (TMP / "cfgsk" / "config.json").write_text(json.dumps({"shell_shadow": True}), encoding="utf-8")
        with mock.patch.dict(os.environ, {"PIIGATE_CONFIG_DIR": str(TMP / "cfgsk")}):
            plain = hook_module.gate(data)
            with mock.patch.object(sk, "skeleton", side_effect=RuntimeError("boom")), mock.patch.object(shadow, "record_skeleton_error", side_effect=OSError("x")):
                self.assertEqual(hook_module.gate(data), plain)

    def test_an_alien_file_keeps_only_what_is_valid(self):
        good = {"cat": "parse-error", "old": "allow", "new": "syntax-error:zsh", "cause": "", "at": ")", "skel": "echo <word> )", "n": 4,
                "first": "2026-11-01", "last": "2026-11-02"}
        evil = [
            {**good, "skel": "echo ${(secretxx)<var>}"}, {**good, "skel": "ls *<zsh-qual:secretabcdefgh>"}, {**good, "skel": "ls -ssh"},
            {**good, "first": "\u0662\u0660\u0662\u0666-01-01"},
            {**good, "skel": "cat /home/anna/secret.csv"}, {**good, "old": "anna's rule"}, {**good, "new": "free text"}, {**good, "cat": "same-allow"},
            {**good, "at": "word"}, {**good, "n": -1}, {**good, "n": True}, {**good, "first": "yesterday"}, "text", None, {**good, "cause": "x"},
        ]
        self.path().parent.mkdir(parents=True, exist_ok=True)
        self.path().write_text(json.dumps({"version": 1, "skipped": 2, "errors": "x", "items": [good, *evil]}), encoding="utf-8")
        data = shadow.read_skeletons()
        self.assertEqual(data["items"], [good])
        self.assertEqual((data["skipped"], data["errors"]), (2, 0))
        self.path().write_text("not json", encoding="utf-8")
        self.assertEqual(shadow.read_skeletons(), {"version": 1, "skipped": 0, "errors": 0, "lost": 0, "items": []})
        self.path().write_text(json.dumps({"items": [good] * (shadow.SKELETON_LIMIT * 3)}), encoding="utf-8")
        self.assertEqual(len(shadow.read_skeletons()["items"]), shadow.SKELETON_LIMIT)

    def test_the_report_groups_and_limits(self):
        shadow.record_skeleton("old-allow-new-deny", "allow", "zsh-code", None, "ls *<zsh-qual:.>")
        for _ in range(3):
            shadow.record_skeleton("old-deny-new-allow", "zsh-syntax", "allow", "eval-argument", "eval <word>")
        shadow.record_skeleton("old-deny-new-allow", "zsh-syntax", "allow", "eval-argument", "eval <quoted>")
        shadow.record_skeleton("parse-error", "allow", "syntax-error:zsh", None, "ls ( <word>", "(")
        text = shadow.skeleton_report()
        self.assertIn("old-deny-new-allow: 4× in 2 skeletons", text)
        self.assertIn("old gate: zsh-syntax; new gate: allow; cause: eval-argument  (4×)", text)
        self.assertIn("old-allow-new-deny: 1× in 1 skeletons", text)
        self.assertIn("[error at: (]", text)
        self.assertLess(text.index("eval <word>"), text.index("eval <quoted>"))  # the most frequent first
        lines = lambda t: [x for x in t.splitlines() if x.startswith("    ") and "×" in x]  # noqa: E731
        self.assertEqual(len(lines(text)), 4)
        self.assertEqual(len(lines(shadow.skeleton_report(1))), 3)  # one skeleton per category
        self.assertEqual(shadow.skeleton_report(0).count("eval <"), 1)  # a nonsense limit is 1

    def test_reset_deletes_the_skeletons_too(self):
        self.watch("(cd ../Sensitive-data); cat people.csv")
        self.assertTrue(self.path().exists())
        shadow.reset()
        self.assertFalse(self.path().exists())
        self.assertFalse(Path(shadow.path()).exists())

    def test_the_summary_line_is_in_the_report(self):
        self.watch("(cd ../Sensitive-data); cat people.csv")
        self.assertIn("skeletons stored: 1 different (limit 500; skipped 0, errors 0, lost under a busy lock 0) — `piigate shadow --skeletons`", shadow.report())

    def test_a_symlink_as_the_skeleton_file_is_not_followed(self):
        victim = TMP / "victim-sk"
        victim.write_text("keep", encoding="utf-8")
        self.path().parent.mkdir(parents=True, exist_ok=True)
        self.path().symlink_to(victim)
        self.watch("(cd ../Sensitive-data); cat people.csv")  # replaces the link with a regular file (os.replace), never writes through it
        self.assertEqual(victim.read_text(encoding="utf-8"), "keep")

    def test_the_agent_is_denied_the_clearing_but_may_read(self):
        g = gate.Gate(self.cfg, self.cwd)
        self.assertIsNotNone(g.bash("piigate shadow-reset"))
        self.assertIsNone(g.bash("piigate shadow --skeletons"))
        self.assertIsNotNone(g.bash(f"cat {self.path()}"))


def tearDownModule():
    shutil.rmtree(TMP, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()

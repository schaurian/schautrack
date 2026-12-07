"""Tests for gen_strings.py. Run: python3 -m unittest android/scripts/test_gen_strings.py"""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gen_strings  # noqa: E402


class GenStringsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.src = self.root / "src"
        self.res = self.root / "res"

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, lang, ns, data):
        d = self.src / lang
        d.mkdir(parents=True, exist_ok=True)
        (d / f"{ns}.json").write_text(json.dumps(data), encoding="utf-8")

    def gen(self, lang="en"):
        files = gen_strings.generate(self.src, self.res)
        return files[self.res / gen_strings.values_dir(lang) / gen_strings.OUT_NAME]

    def test_placeholders_become_positional_args(self):
        self.write("en", "dashboard", {"left": "{{n}} left of {{goal}}"})
        self.assertIn('<string name="dashboard__left">%1$s left of %2$s</string>', self.gen())

    def test_reused_variable_keeps_its_index(self):
        self.write("en", "common", {"x": "{{a}} and {{b}} and {{a}}"})
        self.assertIn(">%1$s and %2$s and %1$s<", self.gen())

    def test_translation_reordering_keeps_the_english_argument_positions(self):
        self.write("en", "dashboard", {"left": "{{n}} left of {{goal}}"})
        self.write("de", "dashboard", {"left": "von {{goal}} noch {{n}}"})
        self.assertIn(">von %2$s noch %1$s<", self.gen("de"))

    def test_one_other_become_plurals(self):
        self.write("en", "common", {"x_one": "1 day", "x_other": "{{count}} days"})
        out = self.gen()
        self.assertIn('<plurals name="common__x">', out)
        self.assertIn('<item quantity="one">1 day</item>', out)
        self.assertIn('<item quantity="other">%1$s days</item>', out)

    def test_polish_gets_few_and_many_filled_from_other(self):
        self.write("en", "common", {"x_one": "1 day", "x_other": "{{count}} days"})
        self.write("pl", "common", {"x_one": "1 dzień", "x_few": "{{count}} dni", "x_other": "{{count}} dnia"})
        out = self.gen("pl")
        self.assertIn('<item quantity="few">%1$s dni</item>', out)
        self.assertIn('<item quantity="many">%1$s dnia</item>', out)

    def test_french_one_without_placeholder_suppresses_implied_quantity_only_there(self):
        self.write("en", "common", {"w_one": " week", "w_other": " weeks", "d_one": "{{count}} day", "d_other": "{{count}} days"})
        self.write("fr", "common", {"w_one": " semaine", "w_other": " semaines", "d_one": "{{count}} jour", "d_other": "{{count}} jours"})
        out = self.gen("fr")
        self.assertIn('<plurals name="common__w" tools:ignore="ImpliedQuantity">', out)
        self.assertIn('<plurals name="common__d">', out)
        self.assertNotIn("ImpliedQuantity", self.gen("en"))

    def test_bare_key_next_to_its_plural_is_dropped_for_the_plural(self):
        self.write("en", "common", {"log": "Log {{count}}", "log_one": "Log one", "log_other": "Log {{count}}"})
        out = self.gen()
        self.assertIn('<plurals name="common__log">', out)
        self.assertNotIn('<string name="common__log">', out)

    def test_apostrophe_and_quote_are_literal(self):
        # Compose resources do not unescape \' or \": an Android-style escape would show its backslash.
        self.write("en", "common", {"x": "Don't say \"no\""})
        self.assertIn(">Don't say \"no\"<", self.gen())

    def test_markup_and_ampersand_are_entities_at_and_question_mark_literal(self):
        self.write("en", "common", {"a": "<b>x</b> & y", "b": "@home", "c": "?really", "d": "back\\slash\nnext"})
        out = self.gen()
        self.assertIn(">&lt;b>x&lt;/b> &amp; y<", out)
        self.assertIn(">@home<", out)
        self.assertIn(">?really<", out)
        self.assertIn(">back\\\\slash\\nnext<", out)

    def test_percent_is_literal_with_and_without_args(self):
        # Compose resources substitute only %N$s, so a literal % is written as it is.
        self.write("en", "common", {"a": "{{pct}}% done", "b": "100% sure"})
        out = self.gen()
        self.assertIn(">%1$s% done<", out)
        self.assertIn('<string name="common__b">100% sure</string>', out)

    def test_names_are_lowercased_and_sanitised(self):
        self.write("en", "settings", {"aiSettings": {"key-hint": "Key"}})
        self.assertIn('name="settings__aisettings_key_hint"', self.gen())

    def test_collision_after_sanitising_fails(self):
        self.write("en", "common", {"a-b": "x", "a_b": "y"})
        with self.assertRaises(gen_strings.GenError):
            self.gen()

    def test_plural_suffix_without_other_fails(self):
        self.write("en", "common", {"x_one": "1 day"})
        with self.assertRaises(gen_strings.GenError):
            self.gen()

    def test_keys_missing_in_a_locale_are_left_out_and_extra_keys_dropped(self):
        self.write("en", "common", {"a": "A", "b": "B"})
        self.write("de", "common", {"a": "A-de", "zzz": "only in de"})
        out = self.gen("de")
        self.assertIn('name="common__a"', out)
        self.assertNotIn('name="common__b"', out)
        self.assertNotIn("zzz", out)

    def test_output_is_sorted(self):
        self.write("en", "common", {"b": "B", "a": "A"})
        out = self.gen()
        self.assertLess(out.index('"common__a"'), out.index('"common__b"'))

    def test_check_passes_when_fresh_and_fails_on_a_stale_file(self):
        self.write("en", "common", {"a": "A"})
        args = ["--src", str(self.src), "--res", str(self.res)]
        self.assertEqual(0, gen_strings.main(args))
        self.assertEqual(0, gen_strings.main(args + ["--check"]))
        self.write("en", "common", {"a": "A changed"})
        self.assertEqual(1, gen_strings.main(args + ["--check"]))

    def test_check_fails_on_a_missing_file(self):
        self.write("en", "common", {"a": "A"})
        self.assertEqual(1, gen_strings.main(["--src", str(self.src), "--res", str(self.res), "--check"]))


if __name__ == "__main__":
    unittest.main()

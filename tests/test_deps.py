import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from secalerts import deps, engine  # noqa: E402
from secalerts.models import Finding  # noqa: E402

GO_MOD = """module example.com/me/app

go 1.25

require github.com/gin-gonic/gin v1.10.0

require (
\tgithub.com/jackc/pgx/v5 v5.7.1
\tgolang.org/x/crypto v0.31.0 // indirect
\tgithub.com/google/uuid v1.6.0
)

replace github.com/foo/bar => ../bar
"""

REQS = """# app
Django==5.1.4
requests>=2.32  # http
python_jose[cryptography]
-r other.txt
git+https://github.com/x/y.git
"""

PKG = '{"dependencies": {"express": "^5.0.0", "@nestjs/core": "^11"}, "devDependencies": {"jest": "^30"}}'


def F(title="", summary="", products=(), **kw):
    return Finding(key=kw.pop("key", title or "k"), title=title, url="", summary=summary,
                   products=set(products), **kw)


class ParseTests(unittest.TestCase):
    def test_go_mod(self):
        names = [d.name for d in deps.parse_go_mod(GO_MOD)]
        self.assertEqual(names, ["github.com/gin-gonic/gin", "github.com/jackc/pgx/v5",
                                 "golang.org/x/crypto", "github.com/google/uuid"])
        d = deps.parse_go_mod(GO_MOD)
        self.assertEqual([x.short for x in d], ["gin", "pgx", "crypto", "uuid"])
        # too short / generic for text matching
        self.assertEqual([x.text_term for x in d], [None, None, None, None])

    def test_requirements(self):
        self.assertEqual([d.name for d in deps.parse_requirements(REQS)],
                         ["django", "requests", "python-jose"])

    def test_package_json(self):
        self.assertEqual([d.name for d in deps.parse_package_json(PKG)], ["@nestjs/core", "express", "jest"])

    def test_load_files_and_bad_ones(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "go.mod").write_text(GO_MOD)
            (Path(d) / "weird.lock").write_text("x")
            got = deps.load([str(Path(d) / "go.mod"), str(Path(d) / "weird.lock"),
                             str(Path(d) / "missing.txt"), "http://insecure/go.mod"])
            self.assertEqual(len(got), 4)


class MatchTests(unittest.TestCase):
    def setUp(self):
        self.w = deps.Watch(deps.parse_go_mod(GO_MOD) + deps.parse_requirements(REQS)
                            + deps.parse_package_json(PKG))

    def test_exact_package_match_even_for_short_names(self):
        f = F("Path traversal", products={"go:github.com/gin-gonic/gin", "github.com/gin-gonic/gin"})
        self.assertEqual(self.w.hits(f), ["github.com/gin-gonic/gin"])

    def test_word_match_in_text(self):
        self.assertEqual(self.w.hits(F("Django SQL injection in QuerySet")), ["django"])
        self.assertEqual(self.w.hits(F("Express.js open redirect")), ["express"])
        self.assertEqual(self.w.hits(F("x", "Express.js open redirect")), [])  # not from summaries

    def test_no_false_positives(self):
        for title in ["Login bypass in plugin engine", "Expressive templates RCE", "djangoish cms XSS",
                      "Generic crypto weakness", "UUID collision", "Requests-toolbelt thing",
                      "Crafted HTTP requests crash nginx"]:
            self.assertEqual(self.w.hits(F(title)), [], title)

    def test_select_bonus_and_watchlist_mode(self):
        fs = [F("Django RCE", key="A", severity="high"), F("Other RCE", key="B", severity="high")]
        cfg = {"filter": {"min_score": 0}}
        picked = engine.select(fs, cfg, self.w)
        self.assertEqual(picked[0].key, "A")
        self.assertEqual(picked[0].score - picked[1].score, 25)
        cfg = {"filter": {"min_score": 0, "mode": "watchlist"}}
        self.assertEqual([f.key for f in engine.select(fs, cfg, self.w)], ["A"])

    def test_config_without_files_is_harmless(self):
        fs = [F("Django RCE", key="A", severity="high")]
        picked = engine.select(fs, {"filter": {"min_score": 0}})
        self.assertEqual(picked[0].watch_hits, [])


if __name__ == "__main__":
    unittest.main()

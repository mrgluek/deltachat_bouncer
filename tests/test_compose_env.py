"""Every setting the code reads from the environment must be passed by docker-compose.yml
(the service has no env_file, so a variable missing from its environment list never reaches
the container) and documented in .env.example. A setting listed in .env.example must be
passed too. No Docker needed: the files are read as text."""
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Read by the code but intentionally not passed through compose (name -> reason).
NOT_PASSED = {
    "BOUNCER_HEAVY_INLINE": "test hook: runs heavy commands in the calling thread",
    "IMAGEIO_FFMPEG_EXE": "imageio-ffmpeg's own override, the bundled binary is used",
}
# Read by the code but intentionally not in .env.example (name -> reason).
NOT_DOCUMENTED = {
    "BOUNCER_HEAVY_INLINE": "test hook, not a setting",
    "IMAGEIO_FFMPEG_EXE": "imageio-ffmpeg's own override, not a setting of the bot",
    "DC_DB_DIR": "set by the Dockerfile and compose to /app/data",
    "DB_PATH": "set by the Dockerfile and compose to /app/data/bouncer.db",
    "PORT": "fixed to 8080 by compose, which also publishes that port",
    "BASE_URL": "documented in the README; the bot also stores it with /setbaseurl",
    "U2NET_HOME": "set by the Dockerfile and compose",
    "REMBG_HOME": "set by the Dockerfile and compose",
}

# environ.get("X"), getenv("X"), environ["X"], environ.setdefault("X"), and the _env_flag("X", ...) helper;
# the name may sit on the next line.
_READ = re.compile(
    r"""(?:environ\.get|getenv|environ\.setdefault|environ\[|_env_flag)\s*\(?\s*["']([A-Z][A-Z0-9_]*)["']"""
)
_SKIP_DIRS = {"tests", "scripts", ".git", ".venv", "venv", "node_modules", "__pycache__"}


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as f:
        return f.read()


def _code_vars():
    found = set()
    for base, dirs, files in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS and not d.startswith(".")]
        for name in files:
            if name.endswith(".py"):
                found.update(_READ.findall(_read(os.path.relpath(os.path.join(base, name), ROOT))))
    return found


def _compose_vars():
    block = _read("docker-compose.yml").split("    environment:\n", 1)[1]
    names = set()
    for line in block.splitlines():
        m = re.match(r"\s+- ([A-Z][A-Z0-9_]*)(?:=|\s*$)", line)
        if not m:
            break
        names.add(m.group(1))
    return names


def _example_vars():
    # Settings are shown commented out ("# NAME=value") or set ("NAME=value").
    return set(re.findall(r"^#?\s*([A-Z][A-Z0-9_]*)=", _read(".env.example"), re.M))


class ComposeEnvTest(unittest.TestCase):
    def test_parsers_find_variables(self):
        self.assertIn("UPTIME_VERDICT", _code_vars())
        self.assertIn("VERDICT_CHECKS", _code_vars())
        self.assertIn("CATALOG_STOPWORDS", _code_vars())  # name on the line after environ.get(
        self.assertIn("DB_PATH", _compose_vars())
        self.assertIn("BASE_URL", _compose_vars())  # pass-through form without a value
        self.assertIn("VERDICT_SAME_NETWORK", _example_vars())

    def test_compose_file_parses(self):
        try:
            import yaml
        except ImportError:  # PyYAML is not a bot dependency
            self.skipTest("PyYAML not installed")
        data = yaml.safe_load(_read("docker-compose.yml"))
        env = data["services"]["bot"]["environment"]
        self.assertIsInstance(env, list)
        self.assertEqual(len(env), len(set(env)), "duplicate entry in the compose environment list")

    def test_code_variables_are_passed_by_compose(self):
        missing = _code_vars() - _compose_vars() - set(NOT_PASSED)
        self.assertEqual(sorted(missing), [], "read by the code, not in the compose environment list")

    def test_example_variables_are_passed_by_compose(self):
        missing = _example_vars() - _compose_vars() - set(NOT_PASSED)
        self.assertEqual(sorted(missing), [], "in .env.example, not in the compose environment list")

    def test_code_variables_are_in_env_example(self):
        missing = _code_vars() - _example_vars() - set(NOT_DOCUMENTED)
        self.assertEqual(sorted(missing), [], "read by the code, not in .env.example")

    def test_allowlists_have_no_stale_entries(self):
        code = _code_vars()
        self.assertEqual(sorted(set(NOT_PASSED) - code), [])
        self.assertEqual(sorted(set(NOT_DOCUMENTED) - code), [])


if __name__ == "__main__":
    unittest.main()

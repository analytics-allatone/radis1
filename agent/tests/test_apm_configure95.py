"""v9.5: APM one-click configure keeps the file's layout - the regexes used \\s and crossed line ends:
nginx got a blank line after every inserted line (blank line above `http {`), postgresql.conf / my.cnf
lost the blank line next to a setting."""
import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from collectors import apm_configure as C  # noqa: E402

NGINX = "user nginx;\n\nevents {\n    worker_connections 768;\n}\n\nhttp {\n\n\taccess_log /var/log/nginx/access.log;\n}\n"


class NginxLayout(unittest.TestCase):
    def test_no_blank_lines_inside_inserted_block(self):
        new, _ = C.plan_nginx(NGINX)
        block = new.split("http {\n", 1)[1].split("\n\n", 1)[0]
        self.assertIn(C.MARK, block)
        self.assertIn("log_format guardlynx", block)
        self.assertNotIn("\n\n", block)
        self.assertTrue(new.startswith("user nginx;\n\nevents {"))
        self.assertIn("\taccess_log /var/log/nginx/access.log guardlynx;", new)
        # exactly the inserted lines are added, nothing else
        self.assertEqual(len(new.splitlines()) - len(NGINX.splitlines()), 10)

    def test_indented_http(self):
        new, _ = C.plan_nginx("  http {\n  }\n")
        self.assertIn("\n      # added by RADIS APM setup\n", new)


class IniLayout(unittest.TestCase):
    PG = "#log_line_prefix = '%m'\n\n#log_min_duration_statement = -1\t# -1 is disabled\n\n#track_io_timing = off\n"

    def test_set_keeps_blank_lines(self):
        new, changed = C._set_ini(self.PG, "log_min_duration_statement", "1000")
        self.assertTrue(changed)
        self.assertEqual(new, "#log_line_prefix = '%m'\n\nlog_min_duration_statement = 1000\n\n#track_io_timing = off\n")

    def test_existing_value_unchanged(self):
        text = "track_io_timing = on   \n\nx = 1\n"
        new, changed = C._set_ini(text, "track_io_timing", "on")
        self.assertFalse(changed)
        self.assertEqual(new, text)

    def test_mysql_section(self):
        text = "[client]\nport = 3306\n\n[mysqld]\n\ndatadir = /var/lib/mysql\n"
        new, changed = C._set_ini(text, "slow_query_log", "ON", section="mysqld")
        self.assertTrue(changed)
        self.assertEqual(new, "[client]\nport = 3306\n\n[mysqld]\nslow_query_log = ON\n\ndatadir = /var/lib/mysql\n")

    def test_shared_preload_appends(self):
        new, _ = C._set_ini("shared_preload_libraries = 'auto_explain'\n\n# x\n", "shared_preload_libraries", "pg_stat_statements")
        self.assertEqual(new, "shared_preload_libraries = 'auto_explain,pg_stat_statements'\n\n# x\n")


class ApacheLayout(unittest.TestCase):
    def test_customlog_switched_keeps_indent_and_blank_line(self):
        text = "LoadModule a b.so\n\n<VirtualHost *:80>\n\n    CustomLog logs/access_log combined\n</VirtualHost>\n"
        new, notes = C.plan_apache(text)
        self.assertIn("\n\n    CustomLog logs/access_log guardlynx\n", new)
        self.assertTrue(any("1 CustomLog" in n or "CustomLog" in n for n in notes))


if __name__ == "__main__":
    unittest.main()

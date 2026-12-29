import unittest
from static_audit import audit_python_source

class TestStaticAudit(unittest.TestCase):
    def test_detects_all_four_hazards(self):
        src = chr(10).join(["def f(a=[]):", "    x = open(chr(97)).read()", "    try:", "        return eval(x)", "    except:", "        return a"])
        res = audit_python_source(src)
        self.assertTrue(res["ok"])
        self.assertEqual(res["finding_count"], 4)
    def test_clean_code_passes(self):
        src = chr(10).join(["def ok(x=None):", "    return x or []"])
        res = audit_python_source(src)
        self.assertEqual(res["finding_count"], 0)

if __name__ == "__main__":
    unittest.main()

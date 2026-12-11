import tempfile
import textwrap
import unittest
from pathlib import Path

from pytaint.frontend.cfg import build_cfg, build_cfgs
from pytaint.frontend.parser import scan_path

EXAMPLES = Path(__file__).resolve().parents[1] / "examples" / "vuln_flask"


def build_from_source(source: str):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp, "m.py")
        path.write_text(textwrap.dedent(source), encoding="utf-8")
        index = scan_path(path)
        functions = list(index.iter_functions())
        assert functions, "源码中必须至少有一个函数"
        return {func.qualname: build_cfg(func) for func in functions}


class LinearCfgTest(unittest.TestCase):
    def test_linear_function_has_entry_block_exit(self):
        cfg = build_from_source(
            """
            def f():
                x = 1
                y = x + 2
            """
        )["f"]

        self.assertEqual(len(cfg.blocks), 4)
        self.assertEqual(cfg.entry, 0)
        self.assertEqual(cfg.exit, 3)
        self.assertEqual(cfg.edge_kinds(), {"fall"})
        self.assertEqual(cfg.unreachable, set())
        self.assertEqual(cfg.successors(cfg.entry), [1])
        self.assertEqual(cfg.successors(1, "fall"), [2])
        self.assertEqual(cfg.successors(2, "fall"), [cfg.exit])

    def test_return_creates_return_edge(self):
        cfg = build_from_source(
            """
            def f():
                return 1
            """
        )["f"]

        self.assertIn("return", cfg.edge_kinds())
        self.assertEqual(cfg.predecessors(cfg.exit, "return"), [1])


class BranchCfgTest(unittest.TestCase):
    def test_if_else_has_true_and_false_edges(self):
        cfg = build_from_source(
            """
            def f(x):
                if x:
                    a = 1
                else:
                    b = 2
                c = 3
            """
        )["f"]

        self.assertIn("true", cfg.edge_kinds())
        self.assertIn("false", cfg.edge_kinds())
        cond = next(b.id for b in cfg.blocks if b.label.startswith("if@"))
        self.assertEqual(len(cfg.successors(cond, "true")), 1)
        self.assertEqual(len(cfg.successors(cond, "false")), 1)
        # 两个分支在 join 块汇合
        join = cfg.blocks[-2].id  # exit 之前是 c = 3
        self.assertEqual(len(cfg.predecessors(join)), 2)

    def test_if_without_else_uses_empty_else_block(self):
        cfg = build_from_source(
            """
            def f(x):
                if x:
                    a = 1
                b = 2
            """
        )["f"]

        cond = next(b.id for b in cfg.blocks if b.label.startswith("if@"))
        false_targets = cfg.successors(cond, "false")
        self.assertEqual(len(false_targets), 1)
        self.assertEqual(cfg.blocks[false_targets[0]].label, "else")
        self.assertFalse(cfg.blocks[false_targets[0]].stmts)


class LoopCfgTest(unittest.TestCase):
    def test_while_has_back_edge_and_break_edge(self):
        cfg = build_from_source(
            """
            def f(items):
                for item in items:
                    if item:
                        break
                return 1
            """
        )["f"]

        kinds = cfg.edge_kinds()
        self.assertIn("back", kinds)
        self.assertIn("true", kinds)
        self.assertIn("false", kinds)
        self.assertIn("break", kinds)

        header = next(b.id for b in cfg.blocks if b.label.startswith("for@"))
        self.assertTrue(cfg.successors(header, "back") or cfg.predecessors(header, "back"))

        # break 跳过循环，直接连到 return 所在块
        break_dst = [e.dst for e in cfg.edges if e.kind == "break"]
        self.assertEqual(len(break_dst), 1)
        return_block = next(
            e.src for e in cfg.edges if e.kind == "return"
        )
        self.assertEqual(break_dst[0], return_block)

    def test_continue_targets_loop_header(self):
        cfg = build_from_source(
            """
            def f(items):
                for item in items:
                    if item:
                        continue
                    use(item)
                return 0
            """
        )["f"]

        header = next(b.id for b in cfg.blocks if b.label.startswith("for@"))
        continue_block = next(
            b.id
            for b in cfg.blocks
            if any(type(s).__name__ == "Continue" for s in b.stmts)
        )
        self.assertEqual(cfg.predecessors(header, "continue"), [continue_block])
        self.assertEqual(cfg.successors(continue_block, "continue"), [header])


class TryCfgTest(unittest.TestCase):
    def test_try_except_finally_has_except_edges(self):
        cfg = build_from_source(
            """
            def f(path):
                try:
                    data = open(path)
                except OSError:
                    data = None
                finally:
                    cleanup()
                return data
            """
        )["f"]

        kinds = cfg.edge_kinds()
        self.assertIn("except", kinds)
        self.assertIn("raise", kinds)
        finally_block = next(b.id for b in cfg.blocks if b.label.startswith("finally@"))
        self.assertTrue(cfg.successors(finally_block))

    def test_unreachable_code_after_return(self):
        cfg = build_from_source(
            """
            def f():
                return 1
                dead = 2
            """
        )["f"]

        dead_block = next(b.id for b in cfg.blocks if any(type(s).__name__ == "Assign" for s in b.stmts))
        self.assertIn(dead_block, cfg.unreachable)


class ExampleProjectTest(unittest.TestCase):
    def test_all_example_functions_build_clean_cfgs(self):
        index = scan_path(EXAMPLES)
        cfgs = build_cfgs(index)

        self.assertEqual(len(cfgs), 6)
        for cfg in cfgs:
            self.assertEqual(cfg.unreachable, set(), cfg.function.qualname)
            self.assertEqual(cfg.blocks[cfg.exit].label, "exit")
            self.assertTrue(cfg.predecessors(cfg.exit), cfg.function.qualname)


if __name__ == "__main__":
    unittest.main()

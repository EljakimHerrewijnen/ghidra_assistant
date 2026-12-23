from __future__ import annotations

from contextlib import contextmanager
from urllib.parse import urlparse
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from ghidra_assistant.utils.ghidra.mcp_hydra import MCPHydraBackend


@contextmanager
def server(programs, blocks=None):
    calls = []

    def request(method, url, params=None, **kwargs):
        calls.append((method, url, params))
        parsed = urlparse(url)
        if parsed.path == "/instances":
            result = [
                {"port": port, "file": "program.bin", "project": "Project"}
                for port in programs
            ]
            payload = {"success": True, "result": result}
        elif parsed.path == "/program":
            payload = {"success": True, "result": programs[parsed.port]}
        elif parsed.path == "/memory/blocks" and blocks is not None:
            offset = params["offset"]
            payload = {"success": True, "size": len(blocks), "result": blocks[offset:offset + params["limit"]]}
        else:
            payload = {"success": True, "result": {}}
        return Mock(ok=True, status_code=200, json=lambda: payload)

    with patch("ghidra_assistant.utils.ghidra.mcp_hydra.requests.request", side_effect=request):
        yield calls


def program(folder):
    return {"programId": f"Project:/{folder}/program.bin", "name": "program.bin"}


class ProgramSelectionTests(unittest.TestCase):
    def test_function_bytes_cover_long_disjoint_instruction_ranges(self):
        instructions = [
            {'address': format(0x1000 + 4 * index + (0x100 if index >= 40 else 0), 'x'),
             'bytes': '1F2003D5', 'mnemonic': 'nop', 'operands': ''}
            for index in range(80)
        ]
        instructions[-1].update(bytes='C0035FD6', mnemonic='ret')
        backend = MCPHydraBackend.__new__(MCPHydraBackend)
        backend.http = Mock()
        backend.http.get.side_effect = lambda path, **kwargs: {
            'success': True,
            'result': {'instructions': instructions, 'totalInstructions': 80}
            if path.endswith('/disassembly') else {},
        }
        backend.get_xrefs_to = Mock(return_value=[])
        backend.get_xrefs_from = Mock(return_value=[])
        function = backend.get_function(SimpleNamespace(address='1000', name='large'))
        self.assertEqual(function.size, 320)
        self.assertEqual(function.raw_bytes, bytes.fromhex('1F2003D5' * 79 + 'C0035FD6'))
        backend.http.get.assert_any_call('functions/1000/disassembly', params={'limit': 0})

    def test_truncated_function_listing_is_rejected(self):
        backend = MCPHydraBackend.__new__(MCPHydraBackend)
        backend.http = Mock()
        backend.http.get.return_value = {
            'success': True, 'result': {'instructions': [], 'totalInstructions': 100},
        }
        with self.assertRaisesRegex(ValueError, 'truncated'):
            backend.get_function(SimpleNamespace(address='1000', name='large'))

    def test_gui_mutations_require_opt_in_and_leave_reads_unchanged(self):
        with server({8192: program('old')}) as calls:
            backend = MCPHydraBackend(program_id='Project:/old/program.bin')
            backend.rename_function_by_address('0x1000', 'before')
            self.assertIsNone(calls[-1][2])
            backend.set_allow_gui_changes(True)
            backend.rename_function_by_address('0x1000', 'after')
            self.assertEqual(calls[-1][2], {'allowGui': 'true'})
            backend.get_program_info()
            self.assertNotIn('allowGui', calls[-1][2] or {})

    def test_gui_opt_in_retains_program_identity_guard(self):
        programs = {8192: program('old')}
        with server(programs) as calls:
            backend = MCPHydraBackend(program_id='Project:/old/program.bin')
            backend.set_allow_gui_changes(True)
            programs[8192] = program('new')
            with self.assertRaisesRegex(ValueError, 'program changed'):
                backend.rename_function_by_address('0x1000', 'wrong')
            self.assertTrue(all(method == 'GET' for method, _, _ in calls))

    def test_program_id_selects_duplicate_names_independently_of_ports(self):
        for old_port, new_port in ((8192, 8193), (8193, 8192)):
            with self.subTest(old_port=old_port), server({old_port: program("old"), new_port: program("new")}):
                backend = MCPHydraBackend(port=8192, program_id="Project:/old/program.bin")
                self.assertEqual(backend.selected_instance["port"], old_port)
                self.assertEqual(backend.get_program_info()["programId"], "Project:/old/program.bin")

    def test_unique_basename_uses_actual_project_instead_of_folder_label(self):
        with server({8192: program("old")}):
            backend = MCPHydraBackend(project_name="Project", file_name="program.bin")
            self.assertEqual(backend.program_id, "Project:/old/program.bin")

    def test_ambiguous_basename_is_rejected_even_with_port(self):
        with server({8192: program("old"), 8193: program("new")}) as calls:
            with self.assertRaisesRegex(ValueError, "unique"):
                MCPHydraBackend(port=8193, file_name="program.bin")
        self.assertTrue(all(method == "GET" for method, _, _ in calls))

    def test_missing_duplicate_and_conflicting_program_ids_do_not_write(self):
        cases = (
            ({8192: program("other")}, {}),
            ({8192: program("old"), 8193: program("old")}, {}),
            ({8192: program("old")}, {"file_name": "wrong.bin"}),
        )
        for programs, kwargs in cases:
            with self.subTest(programs=programs), server(programs) as calls:
                with self.assertRaises(ValueError):
                    MCPHydraBackend(program_id="Project:/old/program.bin", **kwargs)
                self.assertTrue(all(method == "GET" for method, _, _ in calls))

    def test_program_switch_blocks_mutation(self):
        programs = {8192: program("old")}
        with server(programs) as calls:
            backend = MCPHydraBackend(program_id="Project:/old/program.bin")
            programs[8192] = program("new")
            with self.assertRaisesRegex(ValueError, "program changed"):
                backend.verify_program()
            with self.assertRaisesRegex(ValueError, "program changed"):
                backend.http.post("functions", {"name": "wrong"})
            self.assertTrue(all(method == "GET" for method, _, _ in calls))

    def test_memory_map_reads_every_page(self):
        blocks = [{"start": hex(index * 16), "size": 16, "isInitialized": True} for index in range(123)]
        with server({8192: program("old")}, blocks=blocks):
            backend = MCPHydraBackend(program_id="Project:/old/program.bin")
            self.assertEqual(backend.get_ghidra_memory_maps(), blocks)


if __name__ == "__main__":
    unittest.main()

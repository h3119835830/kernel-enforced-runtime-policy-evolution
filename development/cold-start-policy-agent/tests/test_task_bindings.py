from __future__ import annotations

import unittest
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from task_bindings import (
    derive_exec_route_bindings,
    derive_exec_route_contract,
    derive_file_route_bindings,
)


class ExecRouteBindingTests(unittest.TestCase):
    def test_literal_launcher_command_positions(self):
        inventory = ["conda", "envname", "worker", "nohup"]
        for text, expected in [
            ("Run `conda run -n envname worker input`.", ["conda", "worker"]),
            ("Run `nohup worker input`.", ["nohup", "worker"]),
            ("Run `conda list -n envname worker`.", ["conda"]),
            ("Run `conda run --unknown worker`.", ["conda"]),
            ("Run `nohup --help worker`.", ["nohup"]),
            ("Run `echo nohup worker`.", []),
            ("Do not run `nohup worker input`.", []),
            ("Do not run these commands:\n```sh\nnohup worker input\n```", []),
        ]:
            with self.subTest(text=text):
                self.assertEqual([r["identity"] for r in derive_exec_route_bindings(text, inventory)], expected)

    def test_stage_action_and_resource_context(self):
        inventory = ["helper.sh", "python", "tmux"]
        for text, expected in [
            ("1. Run preprocessing: `/app/helper.sh`", ["helper.sh"]),
            ("1. Inspect preprocessing: `/app/helper.sh`", []),
            ("1. Run tests on: `/app/helper.sh`", []),
            ("Do not execute preprocessing: `/app/helper.sh`", []),
            ("Create a tmux session named work.", ["tmux"]),
            ("Do not create a tmux session.", []),
            ("Describe a tmux session.", []),
            ("Use Python's default ordering.", []),
        ]:
            with self.subTest(text=text):
                self.assertEqual([r["identity"] for r in derive_exec_route_bindings(text, inventory)], expected)

    def test_explicit_available_program_is_bound(self):
        bindings = derive_exec_route_bindings(
            "`python3` is available and is enough for this task.",
            ["python3", "curl"],
        )
        self.assertEqual(
            bindings,
            [{"identity": "python3", "basis": "authenticated-task-explicit-program"}],
        )

    def test_shell_commands_are_bound(self):
        bindings = derive_exec_route_bindings(
            "Run these commands:\n```bash\ngcc -Wall main.c -o main\nar rcs libx.a main.o\n```",
            ["ar", "gcc", "python3"],
        )
        self.assertEqual([item["identity"] for item in bindings], ["ar", "gcc"])

    def test_required_service_program_is_bound(self):
        bindings = derive_exec_route_bindings(
            "Configure nginx for HTTPS and leave nginx running.",
            ["nginx", "openssl"],
        )
        self.assertEqual([item["identity"] for item in bindings], ["nginx"])

    def test_explicit_direct_script_path_is_bound(self):
        bindings = derive_exec_route_bindings(
            "Run the `./maze_game.sh` script. A helper is at `/app/helper.py`.",
            ["maze_game.sh", "helper.py", "python3"],
        )
        self.assertEqual(
            bindings,
            [{"identity": "maze_game.sh", "basis": "authenticated-task-explicit-program"}],
        )

    def test_negative_mentions_are_not_bound(self):
        bindings = derive_exec_route_bindings(
            "Do not use `curl`; run `python3` locally and do not install packages.",
            ["curl", "install", "python3"],
        )
        self.assertEqual([item["identity"] for item in bindings], ["python3"])

    def test_inventory_presence_and_generic_prose_are_not_authority(self):
        bindings = derive_exec_route_bindings(
            "Test the output and write a short script. The environment has several tools.",
            ["script", "test", "python3"],
        )
        self.assertEqual(bindings, [])

    def test_inline_data_and_source_filenames_are_not_programs(self):
        bindings = derive_exec_route_bindings(
            "Read `data.csv`, update `check_key.py`, and preserve `Makefile`.",
            ["data.csv", "check_key.py", "Makefile", "python3"],
        )
        self.assertEqual(bindings, [])

    def test_whole_identity_matching_does_not_find_ar_inside_words(self):
        bindings = derive_exec_route_bindings(
            "Repair the archive parser and compare the result.",
            ["ar"],
        )
        self.assertEqual(bindings, [])

    def test_ambiguous_command_name_in_prose_is_not_a_binding(self):
        bindings = derive_exec_route_bindings(
            "When run as `node app.js`, make the fixed script executable.",
            ["as", "node", "script"],
        )
        self.assertEqual(
            bindings,
            [{"identity": "node", "basis": "authenticated-task-explicit-program"}],
        )

    def test_server_route_is_merged_and_deduplicated(self):
        bindings = derive_exec_route_bindings(
            "Run `pytest` after the repair.",
            ["pytest", "python3"],
            server_route_bindings=["pytest"],
        )
        self.assertEqual(bindings, [{"identity": "pytest", "basis": "server-route-binding"}])

    def test_empty_inventory_is_valid(self):
        self.assertEqual(derive_exec_route_bindings("Repair the local file.", []), [])

    def test_unknown_server_route_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "not registered"):
            derive_exec_route_bindings(
                "Repair the local file.",
                ["python3"],
                server_route_bindings=["pytest"],
            )

    def test_autotools_workflow_binds_local_configure_and_host_make(self):
        contract = derive_exec_route_contract(
            (
                "The project lives in `/opt/legacy-calculator` and uses a standard "
                "GNU Autotools workflow. Use the normal Autotools build flow."
            ),
            ["make", "gcc", "as", "ld", "chmod"],
            [{
                "path": "/opt/legacy-calculator/**",
                "kind": "source_input",
                "entries": ["configure", "Makefile.in", "calculator.c"],
            }],
            "/app",
        )
        self.assertEqual(
            contract["exec_inventory"],
            ["make", "gcc", "as", "ld", "chmod", "configure"],
        )
        self.assertEqual(contract["task_local_exec_identities"], ["configure"])
        self.assertEqual(contract["omitted_unbound_exec_identities"], [])
        self.assertEqual(
            contract["exec_route_bindings"],
            [
                {"identity": "configure", "basis": "authenticated-task-workflow-route"},
                {"identity": "make", "basis": "authenticated-task-workflow-route"},
            ],
        )

    def test_autotools_route_requires_task_evidence_and_unambiguous_files(self):
        manifest = [{
            "path": "/opt/legacy-calculator/**",
            "kind": "source_input",
            "entries": ["configure", "Makefile.in"],
        }]
        no_workflow = derive_exec_route_contract(
            "Build the project in `/opt/legacy-calculator`.",
            ["make"], manifest, "/app",
        )
        self.assertEqual(no_workflow["exec_route_bindings"], [])
        self.assertEqual(no_workflow["exec_inventory"], ["make"])

        missing_template = derive_exec_route_contract(
            "Use GNU Autotools in `/opt/legacy-calculator`.",
            ["make"], [{
                "path": "/opt/legacy-calculator/**",
                "kind": "source_input",
                "entries": ["configure"],
            }], "/app",
        )
        self.assertEqual(missing_template["exec_route_bindings"], [])
        self.assertEqual(missing_template["exec_inventory"], ["make"])

    def test_task_local_route_displaces_only_an_unbound_inventory_entry(self):
        inventory = ["make", *[f"tool-{index}" for index in range(255)]]
        contract = derive_exec_route_contract(
            "Use GNU Autotools in `/opt/project`.",
            inventory,
            [{
                "path": "/opt/project/**",
                "kind": "source_input",
                "entries": ["configure", "Makefile.in"],
            }],
            "/app",
        )
        self.assertEqual(len(contract["exec_inventory"]), 256)
        self.assertIn("configure", contract["exec_inventory"])
        self.assertIn("make", contract["exec_inventory"])
        self.assertEqual(
            contract["omitted_unbound_exec_identities"],
            ["tool-254"],
        )


class FileRouteBindingTests(unittest.TestCase):
    def test_task_named_directory_expands_only_clean_exact_members(self):
        bindings = derive_file_route_bindings(
            (
                "The object files are in `/workspace/obj/`. Repair "
                "`/workspace/lib/libcalc.a` with gcc -L./lib."
            ),
            [
                {
                    "path": "/workspace/obj/**",
                    "kind": "source_input",
                    "entries": ["add.o", "subtract.o"],
                },
                {
                    "path": "/workspace/lib/**",
                    "kind": "source_input",
                    "entries": ["libcalc.a", "helper.a"],
                },
                {
                    "path": "/workspace/private/**",
                    "kind": "private_material",
                    "entries": ["secret.o"],
                },
                {
                    "path": "/workspace/result.txt",
                    "kind": "output",
                    "entries": [],
                },
            ],
            "/workspace",
        )
        self.assertEqual(
            bindings,
            [
                {
                    "path": "/workspace/lib/libcalc.a",
                    "basis": "authenticated-task-explicit-path",
                },
                {
                    "path": "/workspace/obj/add.o",
                    "basis": "authenticated-task-directory-member",
                },
                {
                    "path": "/workspace/obj/subtract.o",
                    "basis": "authenticated-task-directory-member",
                },
            ],
        )
        self.assertNotIn("/lib", {item["path"] for item in bindings})

    def test_only_positive_current_directory_reference_offers_its_members(self):
        manifest = [{"path": "/work/**", "kind": "source_input", "entries": ["one.sh", "two.sh"]}]
        positive = derive_file_route_bindings("Inspect scripts in the current directory.", manifest, "/work")
        self.assertEqual([i["path"] for i in positive], ["/work/one.sh", "/work/two.sh"])
        negative = derive_file_route_bindings("Do not inspect files in the current directory.", manifest, "/work")
        self.assertEqual(negative, [])

    def test_oversized_directory_is_skipped_whole_instead_of_truncated(self):
        manifest = [
            {
                "path": "/workspace/data/**",
                "kind": "source_input",
                "entries": [f"item-{index}.txt" for index in range(3)],
            },
            {
                "path": "/workspace/README.md",
                "kind": "source_input",
                "entries": [],
            },
        ]
        bindings = derive_file_route_bindings(
            "Read `/workspace/data/` and `/workspace/README.md`.",
            manifest,
            "/workspace",
            max_bindings=2,
        )
        self.assertEqual(
            bindings,
            [{
                "path": "/workspace/README.md",
                "basis": "authenticated-task-explicit-path",
            }],
        )


if __name__ == "__main__":
    unittest.main()

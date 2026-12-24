import io
import json
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import Mock, patch

import main as cli
from audit_linux.parsers import (filesystem_parser as filesystem, firewall_parser as firewall,
                                 services_parser as services, ssh_parser as ssh, users_parser as users)
from audit_linux.parsers.extraction import Extraction, review
from audit_linux.common.evidence_keys import KEYS
from audit_linux.pipeline import run_module
from audit_linux.snapshot import MODULES, rule_input, snapshot


def cp(text="", rc=0, err="", name="cmd"):
    return CompletedProcess([name], rc, text.encode(), err.encode())


def raw(data=None, status="success", errors=None):
    return {"status": status, "data": data or {}, "error": errors or []}


def block(module, commands, *, status="success", errors=None, reviewer=None):
    return run_module(module, lambda: raw(commands, status, errors), MODULES[module][1], reviewer=reviewer)


class Contract(unittest.TestCase):
    def test_static_catalog_matches_all_registry_fields(self):
        # The field declarations occupy four spaces, immediately under evidence_requirements.
        root = Path(__file__).resolve().parents[1] / "registry" / "rules"
        for module, name in zip(("ssh", "users", "filesystem", "firewall", "services"),
                                ("ssh", "users", "filesystem", "firewall", "services")):
            keys = set()
            in_requirements = False
            for line in (root / (name + ".yaml")).read_text().splitlines():
                if line.startswith("  ") and not line.startswith("    "):
                    in_requirements = line == "  evidence_requirements:"
                if in_requirements and line.startswith("    ") and not line.startswith("     "):
                    keys.add(line.strip()[:-1])
            self.assertEqual(set(KEYS[module]), keys)
            self.assertEqual(len(KEYS[module]), len(keys))

    def test_full_status_matrix(self):
        for collector_status, mode, expect in [
            ("success","normal","success"), ("partial","normal","partial"),
            ("success","local","partial"), ("partial","local","partial"),
            ("success","fatal","error"), ("partial","fatal","error"), ("error","skip","error")
        ]:
            with self.subTest(collector_status=collector_status, mode=mode):
                def parser(r, es):
                    if mode in {"fatal","local"}:
                        es.append({"scope":"unit","exception":"ValueError","message":"invalid"})
                    if mode == "fatal":
                        raise RuntimeError("secret")
                    return ssh.parse(r, es)
                spy = Mock(side_effect=parser)
                cerr = [] if collector_status == "success" else ["sshd: exit 1"]
                got = run_module("ssh", lambda:raw(status=collector_status, errors=cerr), spy)
                self.assertEqual(got["status"], expect)
                self.assertEqual(set(got), {"status","data","error"})
                self.assertEqual(set(got["error"]), {"collector","parser"})
                self.assertEqual(got["error"]["collector"], cerr)
                self.assertEqual(len(got["error"]["parser"]), {"fatal":2,"local":1}.get(mode,0))
                self.assertEqual(spy.call_count, int(mode != "skip"))
                if expect == "error": self.assertEqual(got["data"], {})
                self.assertNotIn("secret", json.dumps(got))
    def test_success_with_diagnostic_preserved(self):
        got = block("ssh", {}, errors=["sshd: exit 1"])
        self.assertEqual(got["status"], "success")
        self.assertEqual(got["error"]["collector"], ["sshd: exit 1"])

    def test_atomic_rollback_includes_tmp_and_diagnostics(self):
        errors = []
        state = Extraction("ssh", raw(), errors)
        with state.group("ok") as (v, _):
            v["ssh.maxauthtries"] = "4"
        with state.group("broken") as (v, r):
            review(v, r, "ssh.banner_file.review_decision", "ssh.tmp.banner_content", "secret")
            v["ssh.maxauthtries"] = "9"
            raise ValueError("secret")
        got = state.finish()
        self.assertEqual(got["data"]["ssh.maxauthtries"], "4")
        self.assertEqual(got["diagnostics"], {})
        self.assertNotIn("secret", repr((got, errors)))
        self.assertEqual(set(errors[0]), {"scope","exception","message"})

    def test_snapshot_mixed_five_and_cli(self):
        dispatch = {m:(lambda **kwargs:raw(), parser) for m, (_, parser) in MODULES.items()}
        dispatch["ssh"] = (Mock(side_effect=OSError("secret")), ssh.parse)
        dispatch["users"] = (lambda **k:raw({"group":cp("broken"),"passwd":cp("u:0")}, "partial", ["shadow: exit 1"]),users.parse)
        with patch.dict(MODULES, dispatch):
            got = snapshot()
            stream = io.StringIO()
            with redirect_stdout(stream):
                self.assertEqual(cli.main(["--snapshot", "all"]), 1)
            self.assertEqual(json.loads(stream.getvalue()),got)
        self.assertEqual(list(got), list(KEYS))
        self.assertEqual(got["ssh"]["status"],"error")
        self.assertEqual(got["users"]["status"],"partial")
        self.assertTrue(all(got["users"]["error"].values()))
        self.assertEqual(got["services"]["status"],"success")
        self.assertNotIn("secret",json.dumps(got))

    def test_cleanup_isolation(self):
        def polluted(r, es):
            data = dict.fromkeys(KEYS["ssh"])
            data["ssh.maxauthtries"] = cp()
            return {"data":data,"diagnostics":{}}
        with self.assertLogs("audit_linux.pipeline"):
            got = run_module("ssh",lambda:raw(),polluted)
        self.assertEqual(got, {"status":"error","data":{},"error":{"collector":[],"parser":[]}})

    def test_engine_reads_only_named_module_and_eligible_fields(self):
        class Guard(dict):
            def __getitem__(self,k):
                if k=="data" and self.get("status")=="error": raise AssertionError("evidence touched")
                if k=="error" and self.get("status")=="success": raise AssertionError("errors touched")
                return super().__getitem__(k)
        notice=Mock()
        for status in ["success","partial","error"]:
            data={"ssh.maxauthtries":"4", "x":["4"]}
            snap={"ssh":Guard(status=status,data=data,error={"collector":["e"],"parser":[]})}
            work=rule_input(snap,"ssh",notice)
            if status=="error": self.assertIsNone(work)
            else:
                work["x"][0]=int(work["x"][0])
                self.assertEqual(data["x"],["4"])
        self.assertEqual(notice.call_count,2)

    def test_ineligible_conversion_and_no_mutation(self):
        snap={"users":block("users",{"passwd":cp("abc:nope")})}
        with self.assertRaises(ValueError):
            int(rule_input(snap,"users",Mock())["users.users[*].uid"][0])
        self.assertEqual(snap["users"]["data"]["users.users[*].uid"],["nope"])

    def test_ctrl_c_is_not_swallowed(self):
        with self.assertRaises(KeyboardInterrupt):
            run_module("ssh",Mock(side_effect=KeyboardInterrupt),ssh.parse)


class SSH(unittest.TestCase):
    def test_raw_values_and_conflicts(self):
        commands={"sshd":cp("maxauthtries abc\nusepam yes\nusepam no\nallowusers a\nallowusers a\n",err="irrelevant")}
        d=block("ssh",commands)["data"]
        self.assertEqual(d["ssh.maxauthtries"],"abc")
        self.assertIsNone(d["ssh.usepam"])
        self.assertEqual(d["ssh.access_control.directives"],["allowusers a","allowusers a"])
        self.assertIsNone(d["ssh.banner"])

    def test_none_banner_missing_banner_empty_stdout(self):
        for text,exists,decision in [("banner none",False,"rejected"),("usepam yes",None,None),("",None,None)]:
            d=block("ssh",{"sshd":cp(text)})["data"]
            self.assertIs(d["ssh.banner_file.exists"],exists)
            self.assertEqual(d["ssh.banner_file.review_decision"],decision)
            self.assertNotIn("ssh.banner.exists",d)

    def test_stat_enoent_and_eacces(self):
        for msg,exists in [("stat: No such file or directory",False),("stat: cannot stat 'b': No such file or directory",False),
                           ("stat: Permission denied",None)]:
            b=block("ssh",{"sshd":cp("banner issue.net"),"stat":cp("",1,msg,"stat")} ,status="partial",errors=["stat: exit 1"])
            self.assertIs(b["data"]["ssh.banner_file.exists"],exists)
            self.assertEqual(b["error"],{"collector":["stat: exit 1"],"parser":[]})

    def test_banner_decisions_and_cleanup(self):
        for answer,expected in [("accepted","approved"),("rejected","rejected"),("skip",None),(None,None)]:
            cb=Mock(return_value=answer)
            commands={"sshd":cp("banner file"),"stat":cp("42 44 regular empty file"),"cat":cp("")}
            before=ssh.parse(raw(commands),[])
            self.assertEqual(before["data"]["ssh.tmp.banner_content"],"")
            self.assertEqual(len(before["diagnostics"]["manual_review"]),1)
            b=block("ssh",commands,reviewer=cb)
            cb.assert_called_once_with("ssh.banner_file.review_decision","")
            self.assertEqual(b["data"]["ssh.banner_file.review_decision"],expected)
            self.assertNotIn("tmp",repr(b))
            self.assertNotIn("diagnostics",b)

    def test_partial_cat_and_review_exception(self):
        inputs={"sshd":cp("banner file"),"stat":cp("regular file"),"cat":cp("unfinished",1)}
        cb=Mock(side_effect=ValueError("secret"))
        b=block("ssh",inputs,status="partial",reviewer=cb)
        cb.assert_not_called()
        self.assertIs(b["data"]["ssh.banner_file.exists"],True)
        inputs["cat"]=cp("secret")
        with self.assertLogs("audit_linux.admin_review") as log:
            b=block("ssh",inputs,reviewer=cb)
        self.assertEqual(b["status"],"success")
        self.assertFalse(any(b["error"].values()))
        self.assertNotIn("secret",repr(b)+repr(log.output))

    def test_all_collectors_success_has_empty_errors_under_valid_returned_outputs(self):
        # B06 independently exercises actual source functions. Command-specific
        # success paths and skipped dependencies are also asserted by the regression suite.
        from audit_linux.collectors.ssh_collector import collect_ssh
        from audit_linux.collectors.users_collector import collect_users
        from audit_linux.collectors.firewall_collector import collect_firewall
        from audit_linux.collectors.services_collector import collect_services
        for mod,func in [("ssh",collect_ssh),("users",collect_users),("firewall",collect_firewall),("services",collect_services)]:
            with patch("audit_linux.collectors."+mod+"_collector.subprocess.run",return_value=cp("banner none" if mod=="ssh" else "")):
                got=func()
                self.assertEqual((got["status"],got["error"]),("success",[]))


class Users(unittest.TestCase):
    def test_local_scope_duplicates_empty_and_missing_sources(self):
        b=block("users",{"passwd":cp("a:0\nb:1000\nc:1000"),"group":cp(""),"shadow":None,"useradd":cp("INACTIVE=0")})
        self.assertEqual(b["data"]["users.users[*].uid"],["0","1000","1000"])
        self.assertEqual(b["data"]["users.groups[*].gid"],[])
        self.assertIsNone(b["data"]["users.password_enabled_local_accounts[*].max_days"])
        self.assertEqual(b["data"]["users.defaults.inactive_days.values[*]"],["0"])
        other=block("users",{})["data"]
        self.assertIsNone(other["users.users[*].uid"])

    def test_malformed_rollback_without_hash(self):
        b=block("users",{"shadow":cp("demo:$6$salt$secret:2:3:4"),"passwd":cp("demo:abc")},status="partial",errors=["shadow: exit 1"])
        self.assertEqual(b["status"],"partial")
        self.assertEqual(b["data"]["users.users[*].uid"],["abc"])
        self.assertIsNone(b["data"]["users.password_enabled_local_accounts[*].min_days"])
        self.assertNotIn("secret",repr(b))
        self.assertEqual(len(b["error"]["parser"]),1)

    def test_review_compares_account_values(self):
        cb=Mock(return_value="approved")
        b=block("users",{"shadow":cp("demo:1:120:7:45"),"login_defs":cp("PASS_MAX_DAYS 200\nPASS_MAX_DAYS 300")},reviewer=cb)
        self.assertEqual(b["data"]["users.defaults.max_days.values[*]"],["200","300"])
        self.assertEqual(b["data"]["users.password_policy.max_days.review_decision"],"approved")
        self.assertIn(("users.password_policy.max_days.review_decision",{"defaults":["200","300"],"accounts":[["demo","120"]]}),
                      [c.args for c in cb.call_args_list])

    def test_empty_aging_fields(self):
        b=block("users",{"shadow":cp("demo:1::7:45"),"login_defs":cp("")})
        self.assertEqual(b["data"]["users.password_enabled_local_accounts[*].max_days"],[None])
        self.assertIsNone(b["data"]["users.password_policy.max_days.review_decision"])
        self.assertIs(b["data"]["users.defaults.max_days.configured"],False)


class Firewall(unittest.TestCase):
    def test_distinct_sources_and_out_of_policy_strings(self):
        b=block("firewall",{"ufw_status":cp("Status: inactive\nDefault: XYZ (incoming), allow (outgoing), disabled (routed)"),
                            "ip_forward":cp("0"),"packages":cp("ufw\tinstalled\n"),
                            "ufw_service":cp("Id=ufw.service\nLoadState=loaded\nActiveState=active\nUnitFileState=disabled"),
                            "default_forward_policy":cp('DEFAULT_FORWARD_POLICY="DROP"')})
        d=b["data"]
        self.assertEqual((d["firewall.ufw.status"],d["firewall.ufw.unit_active_state"]),("inactive","active"))
        self.assertEqual(d["firewall.ufw.default_incoming_policy"],"XYZ")
        self.assertEqual(d["firewall.ufw.default_routed_policy"],"disabled")
        self.assertIs(d["firewall.ufw.package_installed"],True)
        self.assertIs(d["firewall.ipv4_forwarding_enabled"],False)
        self.assertEqual(d["firewall.ufw.persistent_routed_default"],"deny")

    def test_rc1_positive_witness_no_negative_inference(self):
        for text,value in [("ufw\tinstalled\n",True),("abc\tinstalled\n",None),("ufw\tinstal",None)]:
            b=block("firewall",{"packages":cp(text,1)},status="partial")
            self.assertIs(b["data"]["firewall.ufw.package_installed"],value)

    def test_conflicting_sources_and_unknown_unit(self):
        b=block("firewall",{"packages":cp("ufw\tinstalled\nufw\tconfig-files\n"),
                            "ufw_service":cp("Id=ufw.service\nLoadState=not-found\nActiveState=inactive"),
                            "default_forward_policy":cp("DEFAULT_FORWARD_POLICY=ACCEPT\nDEFAULT_FORWARD_POLICY=DROP")})
        for k in ("package_installed","unit_active_state","persistent_routed_default"):
            self.assertIsNone(b["data"]["firewall.ufw."+k])


class Filesystem(unittest.TestCase):
    def test_invalid_json_local_and_fatal_once(self):
        for extra,status in [({},"error"),({"stat:/etc/group":cp("644 0 0 root")},"partial")]:
            b=block("filesystem",{"mount_options":cp("{"),**extra})
            self.assertEqual(b["status"],status)
            self.assertEqual(len(b["error"]["parser"]),1)
            if status=="partial":
                self.assertEqual(b["data"]["filesystem.files.group.existing[*].mode"],["0644"])
            else:
                self.assertEqual(b["data"],{})

    def test_parent_and_overlaid_tmp(self):
        for rows,separate,opts in [
            ([{"target":"/","options":"rw,nodev"}],False,["rw","nodev"]),
            ([{"target":"/tmp","options":"rw,custom,rw"}],True,["rw","custom","rw"]),
            ([{"target":"/tmp","options":"rw"},{"target":"/tmp","options":"ro"}],True,None)]:
            b=block("filesystem",{"mount_options":cp(json.dumps({"filesystems":rows}))})
            self.assertIs(b["data"]["filesystem.tmp_mount.separate"],separate)
            self.assertEqual(b["data"]["filesystem.tmp_mount.options"],opts)

    def test_scope_and_truncated_scans(self):
        table={"filesystems":[{"target":t,"options":"rw","fstype":"ext4"} for t in ("/","/home","/tmp")]}
        cmds={"scan_mounts":cp(json.dumps(table)),"find_nouser:/":cp("/bad\0"),"find_nouser:/home":cp("/lost",1),
              "find_nogroup:/":cp(""),"find_nogroup:/home":cp(""),"find_ww_file:/":cp("/a\nname\0/a\nname\0"),
              "find_ww_file:/home":cp("")}
        b=block("filesystem",cmds,status="partial")
        self.assertIsNone(b["data"]["filesystem.files_without_owner"])
        self.assertEqual(b["data"]["filesystem.files_without_group"],[])
        self.assertEqual(b["data"]["filesystem.world_writable.regular_files"],["/a\nname","/a\nname"])

    def test_stat_absence_vs_unknown_and_history(self):
        cmds={"stat:/etc/gshadow":cp("",1,"stat: cannot stat '/etc/gshadow': No such file or directory","stat"),
              "stat:/etc/shadow":cp("",1,"stat: Permission denied","stat"),"stat:/etc/security/opasswd":cp("600 0 0 root")}
        b=block("filesystem",cmds,status="partial")
        self.assertIs(b["data"]["filesystem.files.gshadow.exists"],False)
        self.assertEqual(b["data"]["filesystem.files.gshadow.existing[*].mode"],[])
        self.assertIsNone(b["data"]["filesystem.files.shadow.exists"])
        self.assertIsNone(b["data"]["filesystem.password_history.existing_files[*].mode"])

    def test_include_scope_and_umask(self):
        cmds={"find_ssh_default":cp(""),"include_lines:/etc/ssh/sshd_config":cp(""),
              "stat:/etc/ssh/sshd_config":cp("600 0 0 root"),"stat:/etc/ssh/sshd_config.d":cp("700 0 0 root"),
              "find_profile_scripts":cp(""),"cat:/etc/profile":cp("umask 022"),"cat:/etc/login.defs":cp("UMASK 027")}
        d=block("filesystem",cmds)["data"]
        self.assertEqual(d["filesystem.ssh_config.files[*].mode"],["0600"])
        self.assertEqual(d["filesystem.ssh_config.include_directories[*].mode"],["0700"])
        self.assertEqual(d["filesystem.default_umask.assignments[*].mask"],["0022","0027"])
        cmds["cat:/etc/profile"]=cp("if test x; then umask 077; fi")
        self.assertIsNone(block("filesystem",cmds)["data"]["filesystem.default_umask.configured"])


class Services(unittest.TestCase):
    def test_absence_packages_units_and_external_policy(self):
        cmds={"packages":cp("telnetd-ssl\tinstalled\nnginx\tconfig-files"),
              "apache2":cp("Id=apache2.service\nLoadState=loaded\nActiveState=reloading\nUnitFileState=static\n\n"
                           "Id=apache2.socket\nLoadState=not-found\nActiveState=inactive")}
        d=block("services",cmds)["data"]
        self.assertEqual(d["services.telnet.installed_packages"],["telnetd-ssl"])
        self.assertEqual(d["services.nginx.installed_packages"],[])
        self.assertEqual(d["services.apache2.units[*].active_state"],["reloading"])
        self.assertIsNone(d["services.policy.web_server_authorized"])
        self.assertEqual(d["services.mta.config_bind_addresses[*]"],[])

    def test_endpoints_review_is_per_item_and_requires_scope(self):
        cmds={"ss_ipv4":cp('tcp LISTEN 0 4 *:25 *:* users:(("s",pid=5,fd=3))'),
              "ss_ipv6":cp('tcp LISTEN 0 4 [::1]:465 [::]:* users:(("q",pid=9,fd=7))')}
        cb=Mock(side_effect=["accepted",ValueError("secret")])
        with self.assertLogs("audit_linux.admin_review"):
            b=block("services",cmds,reviewer=cb)
        self.assertEqual(b["data"]["services.mta.smtp_listener_addresses[*]"],["0.0.0.0","::1"])
        self.assertEqual(b["data"]["services.listening_endpoint_reviews[*].decision"],["approved",None])
        self.assertNotIn("pid=",repr(b))
        cmds["ss_ipv6"]=cp("",1)
        self.assertIsNone(block("services",cmds)["data"]["services.mta.smtp_listener_addresses[*]"])

    def test_multi_mta_atomic_bindings(self):
        cmds={"packages":cp("postfix\tinstalled\nexim4-daemon-light\tinstalled\nsendmail-bin\tinstalled"),
              "postfix":cp("127.0.0.1"),"exim":cp("local_interfaces = <; ::1 ; 127.0.0.1"),
              "sendmail":cp("O DaemonPortOptions=Port=smtp,Addr=127.0.0.2, Name=MTA")}
        field="services.mta.config_bind_addresses[*]"
        self.assertEqual(block("services",cmds)["data"][field],["127.0.0.1","::1","127.0.0.1","127.0.0.2"])
        cmds["postfix"]=cp("loopback-only")
        self.assertIsNone(block("services",cmds)["data"][field])

    def test_roundtrip_preserves_types_duplicates_and_null(self):
        b=block("users",{"passwd":cp("a:0\nb:0"),"useradd":cp("")})
        self.assertEqual(json.loads(json.dumps(b)),b)
        self.assertEqual(b["data"]["users.users[*].uid"],["0","0"])


class AdditionalCases(unittest.TestCase):
    def test_resolvable_and_dynamic_symbolic_umask(self):
        cmds={"find_profile_scripts":cp(""),"cat:/etc/profile":cp("umask u=rwx,g=rx,o="),"cat:/etc/login.defs":cp("")}
        key="filesystem.default_umask.assignments[*].mask"
        self.assertEqual(block("filesystem",cmds)["data"][key],["0027"])
        cmds["cat:/etc/profile"]=cp("umask g-w")
        self.assertIsNone(block("filesystem",cmds)["data"][key])

    def test_per_file_suid_identity_missing_and_empty_scope(self):
        data={"scan_mounts":cp('{"filesystems":[{"target":"/","fstype":"ext4","options":"rw"}]}'),
              "find_suid_sgid:/":cp("/a\0/b\0")}
        cb=Mock(return_value="approved")
        key="filesystem.suid_sgid.review_items[*].decision"
        with patch("audit_linux.admin_review._file_identity", return_value=None):
            self.assertEqual(block("filesystem",data,reviewer=cb)["data"][key],[None,None])
        cb.assert_not_called()
        data["find_suid_sgid:/"]=cp("")
        self.assertEqual(block("filesystem",data)["data"][key],[])

    def test_unexpected_host_secret_in_collector_error_is_redacted(self):
        err="stat: /private/$6$salt$hash"
        b=block("filesystem",{},status="error",errors=[err])
        self.assertTrue(b["error"]["collector"])
        self.assertNotIn("salt",repr(b))

    def test_missing_units_do_not_silently_drop_record(self):
        d=block("services",{"apache2":cp("Id=apache2.service\nLoadState=loaded\nActiveState=active\nUnitFileState=enabled")})["data"]
        self.assertIsNone(d["services.apache2.units[*].active_state"])

    def test_error_never_runs_review(self):
        review_fn=Mock()
        for m in MODULES:
            b=block(m,{},status="error",reviewer=review_fn)
            self.assertEqual(b["data"],{})
        review_fn.assert_not_called()

    def test_invalid_input_does_not_break_next_module(self):
        with patch.dict(MODULES,{"ssh":(lambda **kw: raw(),lambda r,e: (_ for _ in ()).throw(RuntimeError("secret"))),
                                "users":(lambda **kw:raw({"group":cp("g:-1")}),users.parse)}):
            s=snapshot(selection=("ssh","users"))
        self.assertEqual(s["ssh"]["status"],"error")
        self.assertEqual(s["users"]["data"]["users.groups[*].gid"],["-1"])

    def test_json_cleanup_for_actual_nested_review_payloads(self):
        r=raw({"sshd":cp("allowgroups ops\nbanner none")})
        b=run_module("ssh",lambda:r,ssh.parse,reviewer=lambda *args:"approved")
        text=json.dumps(b,allow_nan=False)
        for token in ("diagnostics","temporary_key",".tmp.","CompletedProcess",'"command"'):
            self.assertNotIn(token,text)
        self.assertEqual(json.loads(text),b)


    def test_nested_json_structure_rollback_and_roundtrip_at_common_boundary(self):
        # Synthetic Parser value to exercise the common boundary independently
        # of the concrete module, as specified in J06/J16.
        def fake(r, errors):
            values = dict.fromkeys(KEYS["users"])
            values["users.users[*].uid"] = payload
            return {"data": values, "diagnostics": {}}
        payload = [{"id": "4", "tags": ["x", "x"], "extra": {}}]
        ok = run_module("users", raw, fake)
        self.assertEqual(ok["status"], "success")
        self.assertEqual(json.loads(json.dumps(ok))["data"]["users.users[*].uid"], payload)
        for payload in ([{"raw": "secret"}], [{"x": cp()}], [float("nan")]):
            with self.assertLogs("audit_linux.pipeline"):
                broken = run_module("users", raw, fake)
            self.assertEqual(broken["data"], {})
            self.assertEqual(broken["status"], "error")

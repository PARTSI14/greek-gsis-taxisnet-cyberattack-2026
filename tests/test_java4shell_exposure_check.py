"""Runs java4shell_exposure_check.sh against fake filesystem roots."""
import pathlib
import subprocess

SCRIPT = pathlib.Path(__file__).parents[1] / "scripts" / "java4shell_exposure_check.sh"
AVX512 = "flags\t\t: fpu sse2 avx2 bmi2 avx512f avx512bw avx512vbmi\n"
NO_AVX512 = "flags\t\t: fpu sse2 avx2 bmi2\n"


def make_root(tmp_path, cpu=AVX512, version="21.0.5", args="", env=""):
    (tmp_path / "proc").mkdir()
    (tmp_path / "proc/cpuinfo").write_text(cpu)
    jdk = tmp_path / "opt/jdk"
    (jdk / "bin").mkdir(parents=True)
    (jdk / "release").write_text(f'JAVA_VERSION="{version}"\n')
    pid = tmp_path / "proc/4242"
    pid.mkdir()
    parts = ["/opt/jdk/bin/java", *args.split(), "-jar", "app.jar"]
    (pid / "cmdline").write_bytes(b"\0".join(p.encode() for p in parts) + b"\0")
    (pid / "environ").write_bytes(env.encode() + b"\0")
    return tmp_path


def run(root):
    return subprocess.run(["bash", str(SCRIPT), "--root", str(root), "--days", "30"],
                          capture_output=True, text=True)


def test_vulnerable_jvm_on_avx512_is_flagged(tmp_path):
    r = run(make_root(tmp_path))
    assert r.returncode == 1, r.stdout
    assert "EXPOSED JVM" in r.stdout
    assert "status=vulnerable" in r.stdout


def test_workaround_flag_on_command_line_mitigates(tmp_path):
    r = run(make_root(tmp_path, args="-XX:-UseBASE64Intrinsics"))
    assert r.returncode == 0, r.stdout
    assert "(mitigated)" in r.stdout


def test_workaround_in_java_tool_options_mitigates(tmp_path):
    r = run(make_root(tmp_path, env="JAVA_TOOL_OPTIONS=-XX:UseAVX=2"))
    assert r.returncode == 0, r.stdout


def test_cpu_without_avx512_is_not_exposed(tmp_path):
    r = run(make_root(tmp_path, cpu=NO_AVX512))
    assert r.returncode == 0, r.stdout
    assert "CPU lacks" in r.stdout


def test_fixed_and_unaffected_versions(tmp_path):
    r = run(make_root(tmp_path, version="21.0.13.1"))
    assert "status=fixed" in r.stdout and r.returncode == 0


def test_java11_not_affected(tmp_path):
    r = run(make_root(tmp_path, version="11.0.25"))
    assert "status=not-affected" in r.stdout and r.returncode == 0


def test_unsupported_line_is_flagged(tmp_path):
    r = run(make_root(tmp_path, version="24.0.2"))
    assert "status=unsupported-affected" in r.stdout and r.returncode == 1


def test_crash_file_in_base64_stub_is_flagged(tmp_path):
    root = make_root(tmp_path, version="21.0.13.1")
    d = root / "opt/app"
    d.mkdir(parents=True)
    (d / "hs_err_pid999.log").write_text("# Problematic frame:\n# v  ~StubRoutines::base64_decodeBlock\n")
    r = run(root)
    assert r.returncode == 1
    assert "JVM crash in Base64/stub code" in r.stdout

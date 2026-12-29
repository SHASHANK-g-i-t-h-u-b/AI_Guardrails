import subprocess
from dataclasses import dataclass


@dataclass
class SandboxResult:
    success: bool
    stdout: str
    stderr: str
    exit_code: int


def execute_in_docker_sandbox(
    python_snippet: str,
    image_name: str = "ai-guardrail-sandbox",
    timeout_sec: int = 5,
) -> SandboxResult:
    """
    Execute untrusted Python snippets inside an ephemeral, hardened container
    built from Dockerfile.sandbox.
    """
    cmd = [
        "docker", "run", "--rm",
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--memory=128m",
        "--cpus=0.5",
        "--pids-limit=32",
        image_name,
        python_snippet,
    ]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            check=False,
        )
        return SandboxResult(
            success=(proc.returncode == 0),
            stdout=proc.stdout.strip()[:500],
            stderr=proc.stderr.strip()[:500],
            exit_code=proc.returncode,
        )
    except subprocess.TimeoutExpired:
        return SandboxResult(
            success=False,
            stdout="",
            stderr="Execution terminated: sandbox timeout exceeded.",
            exit_code=-1,
        )


if __name__ == "__main__":
    print("Safe math test:", execute_in_docker_sandbox("import math; print(math.sqrt(144))"))
    print("Read-only FS test:", execute_in_docker_sandbox("open('/sandbox/test.txt', 'w').write('x')"))

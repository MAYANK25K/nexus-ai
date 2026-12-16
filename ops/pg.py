"""Run pg_dump and pg_restore, inside the database container (the default) or from this computer (CI)."""
import os
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from db.conn import load_env

ROOT = Path(__file__).resolve().parent.parent


@dataclass(frozen=True)
class PgSettings:
    mode: str      # "docker" or "local"
    bin_dir: str   # for "local": the folder with pg_dump, or "" to search PATH
    host: str
    port: str
    user: str
    password: str = field(repr=False)  # a traceback would print it
    database: str

    @classmethod
    def from_env(cls) -> "PgSettings":
        load_env()
        e = os.environ.get
        return cls(mode=e("NEXUS_PG_MODE", "docker"), bin_dir=e("NEXUS_PG_BIN", ""), host=e("POSTGRES_HOST", "127.0.0.1"),
                   port=e("POSTGRES_PORT", "5433"), user=e("POSTGRES_USER", "nexus_admin"),
                   password=e("POSTGRES_PASSWORD", ""), database=e("POSTGRES_DB", "nexus"))

    def _tool(self, name: str) -> str:
        found = shutil.which(name, path=self.bin_dir or None)
        if not found:
            raise FileNotFoundError(f"{name} not found (NEXUS_PG_BIN={self.bin_dir!r})")
        return found

    def command(self, tool: str, *args: str) -> tuple:
        """The command line and the environment for one tool. The password goes into the environment, because other
        users of the computer can read command lines."""
        if self.mode == "docker":
            argv = ["docker", "compose", "--env-file", str(ROOT / ".env"), "-f", str(ROOT / "infra" / "docker-compose.yml"),
                    "exec", "-T", "db", tool, "-U", self.user, *args]
            return argv, None
        argv = [self._tool(tool), "-h", self.host, "-p", self.port, "-U", self.user, *args]
        return argv, {**os.environ, "PGPASSWORD": self.password}

    def run(self, tool: str, *args: str, stdin: bytes = b"") -> bytes:
        argv, env = self.command(tool, *args)
        done = subprocess.run(argv, input=stdin, capture_output=True, env=env, check=False)
        if done.returncode != 0:
            # What the tool printed may contain customer data, so it stays out of the message.
            raise RuntimeError(f"{tool} failed with exit code {done.returncode}")
        return done.stdout

    def dump(self, database: str = "") -> bytes:
        return self.run("pg_dump", "-d", database or self.database, "-Fc")

    def restore(self, dump: bytes, database: str) -> None:
        self.run("pg_restore", "-d", database, "--exit-on-error", stdin=dump)

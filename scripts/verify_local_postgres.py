"""Verify against disposable local PostgreSQL clusters, without Docker.

Requires a PostgreSQL installation containing pgvector and its control/SQL files.
The TCP cluster trusts local connections and binds only loopback for this test.
Never point this script at a retained deployment: it creates its own temporary
clusters, runs the suite, stops its server and removes its temporary files.
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import time


def expanded(path):
    lines = []
    for line in path.read_text().splitlines():
        if line.startswith('\\ir '):
            lines.append(expanded(path.parent / line[4:].strip()))
        elif line.startswith('\\set ON_ERROR_STOP '):
            continue
        elif line.startswith('\\'):
            raise ValueError('Unsupported schema metacommand: ' + line)
        else:
            lines.append(line)
    return '\n'.join(lines) + '\n'


def checked(command, *, sql=None, report):
    result = subprocess.run(command, input=sql, capture_output=True, text=True, timeout=90)
    report.write(result.stdout + result.stderr)
    report.flush()
    if result.returncode or re.search(r'\b(?:ERROR|FATAL|PANIC):', result.stdout + result.stderr):
        raise RuntimeError('Disposable database setup failed; see postgres-setup.txt')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--pg-bin', type=Path, required=True)
    parser.add_argument('--report-dir', type=Path, default=Path('docs/validation/v6'))
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    binaries = args.pg_bin.resolve()
    for name in ('initdb', 'postgres', 'pg_ctl', 'psql'):
        if not (binaries / name).is_file():
            raise SystemExit('PostgreSQL binary missing: ' + name)
    reports = args.report_dir.resolve(); reports.mkdir(parents=True, exist_ok=True)
    roles = 'CREATE ROLE skylee_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;\nCREATE ROLE skylee_worker LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;\nREVOKE CREATE ON SCHEMA public FROM PUBLIC;\n'
    database = 'skylee_validation_test'
    schema = expanded(root / 'db/schema.sql')
    with tempfile.TemporaryDirectory(prefix='skylee-pg-verification-') as temporary, \
            (reports / 'postgres-setup.txt').open('w') as setup, \
            (reports / 'network-postgres.txt').open('w') as server_log:
        base = Path(temporary); single = base / 'single'; network = base / 'network'
        for directory in (single, network):
            checked([str(binaries / 'initdb'), '-D', str(directory), '-U', 'skylee_owner',
                     '--auth-local=trust', '--auth-host=trust', '--no-sync'], report=setup)
        with socket.socket() as allocation:
            allocation.bind(('127.0.0.1', 0)); port = allocation.getsockname()[1]
        psql = [str(binaries / 'psql'), '-X', '-w', '-h', '127.0.0.1', '-p', str(port),
                '-U', 'skylee_owner', '-v', 'ON_ERROR_STOP=1']
        # Create user relations in normal multi-user mode. Creating them during
        # standalone bootstrap can assign reserved system OIDs and invalidate
        # representative RLS tests; the single-user suite explicitly rejects it.
        for directory in (single, network):
            server = subprocess.Popen([str(binaries / 'postgres'), '-D', str(directory), '-h', '127.0.0.1',
                '-p', str(port), '-c', 'unix_socket_directories=', '-c', 'ssl=off'], stdout=server_log, stderr=subprocess.STDOUT)
            try:
                deadline = time.monotonic() + 15
                while True:
                    if server.poll() is not None:
                        raise RuntimeError('Disposable PostgreSQL exited; see network-postgres.txt')
                    ready = subprocess.run([*psql, '-d', 'postgres', '-c', 'SELECT 1'], capture_output=True, text=True, timeout=2)
                    if ready.returncode == 0:
                        break
                    if time.monotonic() >= deadline:
                        raise TimeoutError('Disposable PostgreSQL did not become ready')
                    time.sleep(.1)
                checked([*psql, '-d', 'postgres'], sql=roles, report=setup)
                checked([*psql, '-d', 'postgres', '-c', 'CREATE DATABASE ' + database], report=setup)
                checked([*psql, '-d', database], sql=schema, report=setup)
                if directory == network:
                    environment = checked([*psql, '-d', database, '-qAt', '-c',
                        "SELECT json_build_object('server_version',current_setting('server_version'),"
                        "'pgvector_version',(SELECT extversion FROM pg_extension WHERE extname='vector'),"
                        "'relations',(SELECT count(*) FROM information_schema.tables WHERE table_schema='skylee'),"
                        "'verification','disposable_loopback_role_separated_database')"], report=setup)
                    (reports / 'postgres-environment.json').write_text(environment.stdout)
            except BaseException:
                server.terminate(); server.wait(timeout=10)
                raise
            if directory == single:
                checked([str(binaries / 'pg_ctl'), '-D', str(single), '-m', 'fast', '-w', '-t', '10', 'stop'], report=setup)
                server.wait(timeout=3)
        try:
            env = {**os.environ, 'PYTHONPATH': str(root / 'backend'), 'SKYLEE_RUN_DATABASE_TESTS': '1',
                'SKYLEE_V31_SINGLE_USER_POSTGRES': str(binaries / 'postgres'),
                'SKYLEE_V31_SINGLE_USER_DATA': str(single), 'SKYLEE_V31_SINGLE_USER_DATABASE': database,
                'SKYLEE_V31_ENGINE_REPORT': str(reports / 'v31-engine.txt'),
                'SKYLEE_V4_ENGINE_REPORT': str(reports / 'v4-engine.txt'),
                'SKYLEE_V5_ENGINE_REPORT': str(reports / 'v5-engine.txt'),
                'SKYLEE_V6_ENGINE_REPORT': str(reports / 'database-engine.txt')}
            for role in ('OWNER', 'APP', 'WORKER'):
                env['SKYLEE_TEST_DB_' + role + '_URL'] = f'postgresql://skylee_{role.lower()}@127.0.0.1:{port}/{database}?sslmode=disable'
            with (reports / 'pytest.txt').open('w') as output:
                result = subprocess.run([sys.executable, '-m', 'pytest', '-q',
                    '--junitxml=' + str(reports / 'pytest.xml')], cwd=root, env=env, stdout=output, stderr=subprocess.STDOUT)
            print((reports / 'pytest.txt').read_text()[-16000:])
            return result.returncode
        finally:
            if server.poll() is None:
                subprocess.run([str(binaries / 'pg_ctl'), '-D', str(network), '-m', 'fast', '-w', '-t', '10', 'stop'],
                    stdout=server_log, stderr=subprocess.STDOUT, timeout=15)
                try:
                    server.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    server.kill(); server.wait(timeout=3)


if __name__ == '__main__':
    raise SystemExit(main())

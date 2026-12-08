import os
import socket
import subprocess
import sys
import time


def main():
    proxy_socket, *files = sys.argv[1:]
    with subprocess.Popen([
        '/usr/bin/socat', 'TCP4-LISTEN:8123,bind=127.0.0.1,reuseaddr,fork', f'UNIX-CONNECT:{proxy_socket}',
    ]) as relay:
        try:
            for _ in range(50):
                if relay.poll() is not None:
                    raise RuntimeError('model socket relay exited')
                try:
                    with socket.create_connection(('127.0.0.1', 8123), timeout=0.1):
                        break
                except OSError:
                    time.sleep(0.1)
            else:
                raise RuntimeError('model socket relay did not start')
            model = 'openai/recursive/flint-v1.1:free'
            return subprocess.run([
                '/opt/getzilla-model-tools/aider-0.86.2/bin/aider', '--model', model, '--weak-model', model,
                '--openai-api-base', 'http://127.0.0.1:8123', '--no-stream', '--no-auto-commits',
                '--no-auto-lint', '--no-check-update', '--yes-always', '--message-file', '/dev/stdin', '--', *files,
            ], env={**os.environ, 'OPENAI_API_KEY': 'local-proxy-placeholder'}).returncode
        finally:
            if relay.poll() is None:
                relay.terminate()


if __name__ == '__main__':
    raise SystemExit(main())

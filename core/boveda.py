"""Encrypted API key vault -- F3 step 51.

Encrypts keys with Fernet (AES-128, the `cryptography` standard). The master key
lives in a local file with 0600 permissions; the encrypted file (vault.enc) is
useless without it. Values are NEVER exposed -- only service names are listed.
No home-made crypto.

PURE module (no Flask). Class parameterized by directory, so it's testable."""
import os
import json
import threading

from cryptography.fernet import Fernet


class Vault:
    def __init__(self, directorio):
        self.dir = directorio
        os.makedirs(self.dir, exist_ok=True)
        self.key_file = os.path.join(self.dir, 'vault.key')
        self.enc_file = os.path.join(self.dir, 'vault.enc')
        self._lock = threading.RLock()   # save/delete son leer-modificar-escribir: sin lock se perdian keys

    def _fernet(self):
        if not os.path.exists(self.key_file):
            try:   # 0600 desde el open: antes habia una ventana con permisos del umask
                fd = os.open(self.key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, 'wb') as f:
                    f.write(Fernet.generate_key())
            except FileExistsError:
                pass   # otro hilo la creo primero
        with open(self.key_file, 'rb') as f:
            return Fernet(f.read())

    def _read(self):
        if not os.path.exists(self.enc_file):
            return {}
        # NO devolver {} si no descifra: el siguiente save() sobrescribiria la boveda
        # y se perderian todas las keys. Mejor fallar fuerte.
        with open(self.enc_file, 'rb') as f:
            return json.loads(self._fernet().decrypt(f.read()).decode())

    def _escribir(self, d):
        token = self._fernet().encrypt(json.dumps(d).encode())
        tmp = self.enc_file + '.tmp'
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'wb') as f:
            f.write(token)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.enc_file)   # atomico: un crash no deja la boveda a medias

    def save(self, service, value):
        with self._lock:
            d = self._read()
            d[service] = value
            self._escribir(d)

    def get(self, service):
        return self._read().get(service)

    def servicios(self):
        """Only the configured service NAMES -- never the values."""
        return sorted(self._read().keys())

    def delete(self, service):
        with self._lock:
            d = self._read()
            if service in d:
                del d[service]
                self._escribir(d)
                return True
        return False

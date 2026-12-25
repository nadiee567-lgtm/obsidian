"""La portada (docs/index.html) y el README no deben quedarse con numeros viejos ni enlaces rotos."""
import os
import re

import obsidian_web
from core import correlacion
from core.transforms import REGISTRO

RAIZ = os.path.dirname(os.path.abspath(__file__))


def _leer(ruta):
    with open(os.path.join(RAIZ, ruta), encoding='utf-8') as f:
        return f.read()


assert obsidian_web.app   # importarlo registra los transforms
PORTADA, README = _leer('docs/index.html'), _leer('README.md')


def _conteo():
    # otras pruebas registran transforms de mentira: solo cuentan los del programa
    propios = [t for t in REGISTRO.all_transforms() if 'obsidian_transforms' in t.fn.__code__.co_filename]
    return len(propios), sum(not t.requires_key for t in propios)


def test_numero_de_transforms():
    total, sin_clave = _conteo()
    assert set(re.findall(r'(\d+) transforms', PORTADA.replace(f'{sin_clave} of ', '').replace(f'{sin_clave} de ', ''))) == {str(total)}
    assert f'{sin_clave} of {total} transforms' in PORTADA and f'{sin_clave} de {total} transforms' in PORTADA
    assert f'transforms-{total}-' in README and f'{total} of them' in README


def test_numero_de_reglas():
    propias = sum(n.startswith('r_') for n in dir(correlacion))
    paquete = len(correlacion._PACK_RULES)
    assert f'{propias} built-in rules + {paquete} YAML rules' in README
    assert f'{propias + paquete} rules' in PORTADA and f'{propias + paquete} reglas' in PORTADA


def test_archivos_y_anclas_existen():
    for ruta in re.findall(r'(?:src|href)="((?:img|fonts)/[^"]+)"|url\((fonts/[^)]+)\)', PORTADA):
        assert os.path.exists(os.path.join(RAIZ, 'docs', ''.join(ruta))), ruta
    for ancla in re.findall(r'href="#([^"]+)"', PORTADA):
        assert f'id="{ancla}"' in PORTADA, ancla
    for ruta in re.findall(r'\]\((docs/[^)]+)\)', README):
        assert os.path.exists(os.path.join(RAIZ, ruta)), ruta


def test_portada_en_dos_idiomas_y_sin_terceros():
    assert PORTADA.count('lang="es"') == PORTADA.count('lang="en"') - 1   # el <html> cuenta uno
    assert not re.search(r'(?:src|srcset)="https?:|url\(https?:|<link[^>]+href="https?:', PORTADA)

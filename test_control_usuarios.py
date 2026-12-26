"""El control: a los sitios que dicen "si, existe" se les pregunta por un usuario inventado."""
import pytest
import obsidian_web as ob
from core.modelo import Store
from core.transforms import REGISTRO, run_with_status

LINEAS = {'GitHub': 'https://github.com/{}', '7Cups': 'https://www.7cups.com/@{}'}


def _herramienta(monkeypatch, control=None, cortado=False):
    """Imita a sherlock/maigret: GitHub distingue, 7Cups dice que si a cualquiera."""
    pedidos = []
    def falsa(argv, **k):
        pedidos.append(argv)
        if len(pedidos) == 1:
            out = '\n'.join(f'[+] {s}: {u.format(argv[1])}' for s, u in LINEAS.items())
            return f'[Timeout 150s]\n{out}' if cortado else out
        return control if control is not None else f'[+] 7Cups: {LINEAS["7Cups"].format(argv[1])}'
    monkeypatch.setattr(ob, '_which', lambda c: True)
    monkeypatch.setattr(ob, 'run_tool', falsa)
    return pedidos


def _corre(nombre):
    s = Store()
    e = s.create('user', 'ana')
    prod, status, err = run_with_status(REGISTRO.by_name(nombre), e, s)
    return {p.value for p in prod}, status, err, e.properties


@pytest.mark.parametrize('nombre,bueno', [('sherlock', 'GitHub'), ('maigret', 'https://github.com/ana')])
def test_descarta_los_que_dicen_que_si_a_todo(monkeypatch, nombre, bueno):
    pedidos = _herramienta(monkeypatch)
    vals, status, _, props = _corre(nombre)
    assert vals == {bueno} and status == 'ok' and '7Cups' in props[f'{nombre}_discarded']
    control = pedidos[1]
    assert control[1] != 'ana' and control.count('--site') == 2 and 'GitHub' in control   # solo los que dieron si


@pytest.mark.parametrize('nombre', ['sherlock', 'maigret'])
def test_si_el_control_no_corre_no_se_descarta_nada_y_se_dice(monkeypatch, nombre):
    _herramienta(monkeypatch, control='[Timeout 40s]')
    vals, _, _, props = _corre(nombre)
    assert len(vals) == 2 and 'could not run' in props[f'{nombre}_control']


@pytest.mark.parametrize('nombre', ['sherlock', 'maigret'])
def test_si_se_corta_se_queda_lo_encontrado(monkeypatch, nombre):
    """Agotar el tiempo tiraba todos los hallazgos."""
    _herramienta(monkeypatch, cortado=True)
    vals, status, err, _ = _corre(nombre)
    assert len(vals) == 1 and status == 'error' and 'NOT checked' in err


def test_run_tool_devuelve_lo_parcial():
    import sys
    out = ob.run_tool([sys.executable, '-c', 'import time; print("hallazgo"); time.sleep(9)'], timeout=1)
    assert out.startswith('[Timeout 1s]') and 'hallazgo' in out
    with pytest.raises(RuntimeError, match=r'properly: \[Timeout 1s\]$'):
        ob._check_tool(out)


@pytest.mark.parametrize('aviso,espera,nota', [
    ('"Bot protection" (9.61%)', 'empty', '10% of the sites'),
    ('"Bot protection" (30.0%)\n[!] Too many errors of type "Access denied" (25.0%)', 'error', None),
    ('"Connecting failure"', 'error', None)])
def test_maigret_distingue_unos_sitios_bloqueados_de_no_haber_revisado(monkeypatch, aviso, espera, nota):
    """Con 1 de cada 10 sitios bloqueados decia "NOT checked" de los otros nueve."""
    monkeypatch.setattr(ob, '_which', lambda c: True)
    monkeypatch.setattr(ob, 'run_tool', lambda a, **k: '[!] Too many errors of type ' + aviso)
    _, status, _, props = _corre('maigret')
    assert status == espera and (nota is None or nota in props['maigret_unchecked'])


@pytest.mark.parametrize('malos,buenos,espera,nota', [(1, 9, 'empty', '10% of'), (9, 1, 'error', None), (0, 9, 'empty', None)])
def test_sherlock_cuenta_los_sitios_que_no_pudo_revisar(monkeypatch, malos, buenos, espera, nota):
    """Sin red, sherlock no imprimia nada y salia "vacio"."""
    monkeypatch.setattr(ob, '_which', lambda c: True)
    monkeypatch.setattr(ob, 'run_tool', lambda a, **k: '\n'.join(
        [f'[-] Malo{i}: Error Connecting' for i in range(malos)] + [f'[-] Bueno{i}: Not Found!' for i in range(buenos)]))
    _, status, _, props = _corre('sherlock')
    assert status == espera and (nota or '') in props.get('sherlock_unchecked', '') and ('sherlock_unchecked' in props) == bool(nota)


@pytest.mark.parametrize('vivas,espera', [(True, 'empty'), (False, 'error')])
def test_theharvester_vacio_sin_red_no_es_vacio(monkeypatch, vivas, espera):
    """Imprime lo mismo sin red que sin datos."""
    class Sesion:
        def get(self, *a, **k):
            if not vivas:
                raise ConnectionError('sin red')
            return type('R', (), {'status_code': 200})()
    monkeypatch.setattr(ob, '_which', lambda c: True)
    monkeypatch.setattr(ob, 'run_tool', lambda a, **k: '[*] No emails found.\n[*] No hosts found.')
    monkeypatch.setattr(ob, 'SESSION', Sesion())
    s = Store()
    e = s.create('domain', 'x.com')
    assert run_with_status(REGISTRO.by_name('theharvester'), e, s)[1] == espera

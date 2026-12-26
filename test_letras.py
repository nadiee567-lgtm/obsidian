"""Paginas con acentos cuyo servidor no dice en que codificacion van."""
import pytest
import requests
import obsidian_web as ob

HTML = '<html><head>{}<title>Panadería Niño México</title></head></html>'


@pytest.mark.parametrize('cabecera,meta,real', [
    ('text/html', '', 'utf-8'), ('text/html', '<meta charset="utf-8">', 'utf-8'), ('', '', 'utf-8'),
    ('text/html', '<meta http-equiv="Content-Type" content="text/html; charset=iso-8859-1">', 'latin-1'),
    ('text/html', '', 'cp1252'), ('text/html; charset=utf-8', '<meta charset="iso-8859-1">', 'utf-8'),
    ('text/html', '<meta charset="unicode_escape">', 'utf-8')])   # una pagina hostil no elige cualquier codec
def test_los_acentos_llegan_bien(monkeypatch, cabecera, meta, real):
    r = requests.Response()
    r.status_code = 200
    r.headers['content-type'] = cabecera
    r.encoding = requests.utils.get_encoding_from_headers(r.headers)
    r.iter_content = lambda n: iter([HTML.format(meta).encode(real)])
    monkeypatch.setattr(ob, '_public_ip', lambda u: '93.184.216.34')
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: r)
    assert 'Panadería Niño México' in ob._fetch_seguro('http://x.com').text


def test_un_nombre_que_no_existe_se_dice_y_se_recuerda(monkeypatch):
    """Decia "blocked (SSRF)" y tardaba 130 s: el resolver del sistema, dos veces por esquema."""
    veces = []
    monkeypatch.setattr(ob, '_SIN_DNS', {})
    monkeypatch.setattr(ob, '_nxdomain', lambda h: veces.append(h) or True)
    for _ in range(3):
        with pytest.raises(requests.ConnectionError, match='does not resolve'):
            ob._fetch_seguro('https://muerto.example')
    assert veces == ['muerto.example']
    with pytest.raises(ValueError, match='SSRF'):   # una IP interna sigue siendo un bloqueo
        ob._fetch_seguro('http://10.0.0.1/')
    ob._sin_dns('nas.lan')
    assert veces == ['muerto.example']   # un nombre interno no se pregunta fuera

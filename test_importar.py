"""Importacion de casos Maltego (.mtgx/GraphML) y SpiderFoot (CSV/JSON)."""
import io
import json
import zipfile

import pytest

from core.importar import importar, detectar

GRAPHML = b'''<?xml version="1.0" encoding="UTF-8"?>
<graphml xmlns="http://graphml.graphdrawing.org/xmlns" xmlns:mtg="http://maltego.paterva.com/xml/mtgx">
 <graph edgedefault="directed">
  <node id="n0"><data key="d0"><mtg:MaltegoEntity type="maltego.Domain"><mtg:Properties>
   <mtg:Property name="fqdn" type="string"><mtg:Value>example.com</mtg:Value></mtg:Property>
   <mtg:Property name="whois-info" type="string"><mtg:Value>x</mtg:Value></mtg:Property>
  </mtg:Properties></mtg:MaltegoEntity></data></node>
  <node id="n1"><data key="d0"><mtg:MaltegoEntity type="maltego.IPv4Address"><mtg:Properties>
   <mtg:Property name="ipv4-address" type="string"><mtg:Value>93.184.216.34</mtg:Value></mtg:Property>
  </mtg:Properties></mtg:MaltegoEntity></data></node>
  <node id="n2"><data key="d0"><mtg:MaltegoEntity type="maltego.DNSName"><mtg:Properties>
   <mtg:Property name="fqdn" type="string"><mtg:Value>www.mail.example.com</mtg:Value></mtg:Property>
  </mtg:Properties></mtg:MaltegoEntity></data></node>
  <node id="n3"><data key="d0"><mtg:MaltegoEntity type="maltego.affiliation.Twitter"><mtg:Properties>
   <mtg:Property name="affiliation.uid" type="string"><mtg:Value>alguien</mtg:Value></mtg:Property>
  </mtg:Properties></mtg:MaltegoEntity></data></node>
  <node id="n4"><data key="d0"><mtg:MaltegoEntity type="maltego.Phrase"><mtg:Properties>
   <mtg:Property name="text" type="string"><mtg:Value>hola mundo</mtg:Value></mtg:Property>
  </mtg:Properties></mtg:MaltegoEntity></data></node>
  <edge id="e0" source="n0" target="n1"><data key="d1"><mtg:MaltegoLink type="maltego.link.manual-link">
   <mtg:Properties><mtg:Property name="maltego.link.manual.type"><mtg:Value>resolves</mtg:Value></mtg:Property></mtg:Properties>
  </mtg:MaltegoLink></data></edge>
 </graph>
</graphml>'''

SF_CSV = '''Updated,Type,Module,Source,F/P,Data
2024-01-01 10:00:00,INTERNET_NAME,sfp_dnsresolve,example.com,0,mail.example.com
2024-01-01 10:00:00,IP_ADDRESS,sfp_dnsresolve,mail.example.com,0,93.184.216.34
2024-01-01 10:00:00,TCP_PORT_OPEN,sfp_portscan,93.184.216.34,0,93.184.216.34:443
2024-01-01 10:00:00,EMAILADDR,sfp_email,mail.example.com,0,admin@example.com
2024-01-01 10:00:00,MALICIOUS_IPADDR,sfp_abuse,93.184.216.34,0,AbuseIPDB [93.184.216.34]
2024-01-01 10:00:00,VULNERABILITY_CVE_HIGH,sfp_vuln,93.184.216.34,0,CVE-2021-44228
2024-01-01 10:00:00,EMAILADDR,sfp_email,mail.example.com,1,falso@example.com
2024-01-01 10:00:00,RAW_RIR_DATA,sfp_x,example.com,0,{"blob": 1}
'''


def test_maltego_graphml():
    s, st = importar('caso.graphml', GRAPHML)
    assert st['origen'] == 'maltego' and st['entidades'] == 4 and st['relaciones'] == 1
    assert s.find('domain', 'example.com') and s.find('ip', '93.184.216.34')
    assert s.find('subdomain', 'www.mail.example.com') and s.find('user', 'alguien')
    assert st['tipos_no_mapeados'] == {'maltego.phrase': 1}
    assert s.relations[0].label == 'resolves'
    assert 'import:maltego' in s.find('domain', 'example.com').sources


def test_mtgx_zip():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w') as z:
        z.writestr('Graphs/Graph1.graphml', GRAPHML)
    s, st = importar('caso.mtgx', buf.getvalue())
    assert st['formato'] == 'mtgx' and st['entidades'] == 4


def test_xxe_rechazado():
    malo = b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><graphml>&e;</graphml>'
    with pytest.raises(ValueError):
        importar('x.graphml', malo)


def test_spiderfoot_csv():
    s, st = importar('scan.csv', SF_CSV.encode())
    assert st['origen'] == 'spiderfoot'
    assert s.find('subdomain', 'mail.example.com') and s.find('port', '93.184.216.34:443')
    assert s.find('email', 'admin@example.com') and not s.find('email', 'falso@example.com')
    ip = s.find('ip', '93.184.216.34')
    assert 'threat-listed' in ip.tags and ip.properties['threat_source'] == 'SpiderFoot MALICIOUS_IPADDR'
    assert s.find('cve', 'CVE-2021-44228')
    pares = {(s.get(r.source).value, s.get(r.target).value) for r in s.relations}
    assert ('mail.example.com', '93.184.216.34') in pares and ('93.184.216.34', 'CVE-2021-44228') in pares
    assert st['tipos_no_mapeados'] == {'RAW_RIR_DATA': 1}


def test_spiderfoot_json_y_obsidian_json():
    filas = [{'event_type': 'USERNAME', 'data': 'alguien', 'source_data': 'x', 'module': 'm',
              'false_positive': 0},
             {'event_type': 'ACCOUNT_EXTERNAL_OWNED', 'source_data': 'alguien', 'false_positive': 0,
              'data': 'GitHub (Category: coding)\n<SFURL>https://github.com/alguien</SFURL>'}]
    s, st = importar('scan.json', json.dumps(filas).encode())
    assert s.find('user', 'alguien') and s.find('url', 'https://github.com/alguien') and st['relaciones'] == 1
    propio = json.dumps(s.to_dict()).encode()
    s2, st2 = importar('caso.json', propio)
    assert st2['origen'] == 'obsidian' and len(s2) == len(s)


def test_detectar_basura():
    with pytest.raises(ValueError):
        detectar('x.bin', b'\x00\x01\x02')


def test_ruta_import_file(monkeypatch):
    import obsidian_web as W
    from core.modelo import Store
    monkeypatch.setattr(W, '_store', Store())
    monkeypatch.setattr(W, '_ws_activo', None)
    c = W.app.test_client()
    with c.session_transaction() as ses:
        ses['auth'] = True
    r = c.post('/api/v2/import/file', data={'file': (io.BytesIO(SF_CSV.encode()), 'scan.csv')},
               content_type='multipart/form-data')
    assert r.status_code == 200 and r.get_json()['total_entities'] >= 5
    r = c.post('/api/v2/import/file', data={'file': (io.BytesIO(b'\x00\x01'), 'x.bin')},
               content_type='multipart/form-data')
    assert r.status_code == 400
    assert c.post('/api/v2/import/file').status_code == 400


def test_cli_import(tmp_path, capsys):
    import obsidian_cli as cli
    f = tmp_path / 'scan.csv'
    f.write_text(SF_CSV)
    assert cli.main(['import', str(f), '-w', 'imp-prueba']) == 0
    assert 'spiderfoot' in capsys.readouterr().out
    assert cli._store('imp-prueba').find('cve', 'CVE-2021-44228')
    assert cli.main(['import', str(f), '-w', '../fuera']) == 1

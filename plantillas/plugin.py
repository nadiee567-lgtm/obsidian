"""OBSIDIAN plugin: __NOMBRE__ -- see docs/PLUGINS.md.

Edit, then restart obsidian-web (or re-run the CLI). Check it loaded: `obsidian plugins`."""
import sys

from core.transforms import transform

W = sys.modules.get('obsidian_web') or sys.modules['__main__']   # helpers: _get_json, _fetch_seguro, _dig...


@transform(input='domain', outputs=('subdomain',), name='__NOMBRE__',
           description='Describe what it finds and where from (keyless / needs key)')
def _t___NOMBRE__(entity, ctx):
    # 1. ask the source. W._get_json RAISES on non-200 (contract H4: a failed source is an error, not "clean")
    data = W._get_json('__NOMBRE__', 'https://api.example.org/lookup', params={'q': entity.value}, timeout=12)
    # 2. emit what you found: it is added to the graph, linked to the input, with provenance
    for value in (data or {}).get('results', [])[:50]:
        ctx.emit('subdomain', value, label='__NOMBRE__')
    # 3. optional: tag the input so correlation rules fire, or store a property
    # entity.tag('my-tag'); entity.properties['my_count'] = len(...)

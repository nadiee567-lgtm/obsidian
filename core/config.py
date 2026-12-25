"""OBSIDIAN central configuration -- roadmap step 9.

Paths, ports and constants in a single place instead of scattered through the
code. Port and host can be overridden by environment variable."""
import os

VERSION    = '2.1.0'

HOME       = os.path.expanduser('~')
HOME_INIT  = HOME
CASES_DIR  = os.path.join(HOME, 'obsidian-cases')
# Carpeta de muestras: unico sitio del host que las tools de archivo (strings,
# exiftool, peframe, pdfid...) pueden leer desde la web UI. Ver _tool_arg_ok().
SAMPLES_DIR = os.environ.get('OBSIDIAN_SAMPLES_DIR') or os.path.join(HOME, 'obsidian-samples')
STATIC_DIR = os.path.join(HOME, 'obsidian-static')
CASES_DB   = os.path.join(CASES_DIR, 'casos.db')

PORT       = int(os.environ.get('OBSIDIAN_PORT', 8767))
HOST       = os.environ.get('OBSIDIAN_HOST', '127.0.0.1')
VIS_FILE   = 'vis-network.min.js'

WORKSPACES_DIR = os.path.join(HOME, '.obsidian', 'workspaces')

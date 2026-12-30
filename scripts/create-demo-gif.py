"""Render the built CLI's actual output. Requires Python 3 and Pillow."""
import os
import subprocess
import textwrap
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
FONTS = [
    os.getenv('DEMO_FONT'), 'C:/Windows/Fonts/consola.ttf',
    '/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf', '/System/Library/Fonts/Menlo.ttc',
]
font = ImageFont.truetype(next(f for f in FONTS if f and Path(f).is_file()), 22)
width = 1080
columns = int((width - 80) / font.getlength('M'))
mint, muted, white = '#60ebc6', '#a1b3ca', '#edf3fc'
colors = {'CRITICAL': '#ff838e', 'HIGH': '#ffb175', 'MEDIUM': '#ffdb81'}
frames, durations = [], []


def run(*args):
    return subprocess.check_output(['node', 'dist/cli.js', *args], cwd=ROOT, encoding='utf-8').strip()


def render(command, output, step, duration):
    im = Image.new('RGB', (width, 656), '#0c1320')
    draw = ImageDraw.Draw(im)

    def write(x, y, line, color):
        draw.text((x, y), line, fill=color, font=font, anchor='lt')

    draw.rectangle((0, 0, width, 63), fill='#182439')
    write(38, 22, 'agent-sentinel', white)
    write(width - 254, 22, step, mint)
    write(38, 92, '$ ' + command, mint)
    y = 143
    for line in output.splitlines():
        if not line:
            y += 19
            continue
        first = line.split()[0]
        color = colors.get(first, muted if line.startswith('    >') else white)
        if first in ('Scanned', 'Remediation'):
            color = mint
        elif line.endswith(('.json', '.md')):
            color = '#87c7ff'
        for part in textwrap.wrap(line, columns, subsequent_indent='    '):
            write(38, y, part, color)
            y += 31
    if y > im.height:
        raise ValueError('CLI output exceeds the frame height')
    frames.append(im)
    durations.append(duration)


scan = run('--demo', '--no-color').split('\n\n')
explanation = run('--explain', 'AS008')
render('agent-sentinel --demo', '', '01 / Scan samples', 750)
for count in range(1, len(scan)):
    render('agent-sentinel --demo', '\n\n'.join(scan[:count]), '01 / Scan samples', 750)
render('agent-sentinel --demo', '\n\n'.join(scan), '01 / Scan samples', 4500)
render('agent-sentinel --explain AS008', explanation, '02 / Review a fix', 4300)
frames[0].save(ROOT / 'docs/demo.gif', save_all=True, append_images=frames[1:], duration=durations, loop=0)

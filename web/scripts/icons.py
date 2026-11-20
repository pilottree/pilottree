"""PilotTree's icon: a tree of three nodes on a rounded square. Drawn here so
that no image is in the repository that nothing in it could have made."""
import struct, zlib, math, sys
OUT = sys.argv[1]
BLUE = (29, 95, 209); WHITE = (255, 255, 255)
# In a 100x100 box: a node at the top, two below, joined.
NODES = [(50, 27, 10.5), (28, 71, 10.5), (72, 71, 10.5)]
LINES = [((50, 27), (28, 71)), ((50, 27), (72, 71))]
WIDTH = 6.0
def dist_segment(px, py, a, b):
    ax, ay = a; bx, by = b
    dx, dy = bx - ax, by - ay
    t = max(0.0, min(1.0, ((px - ax) * dx + (py - ay) * dy) / (dx * dx + dy * dy)))
    return math.hypot(px - (ax + t * dx), py - (ay + t * dy))
def inside_square(x, y, inset, radius):
    lo, hi = inset, 100 - inset
    if not (lo <= x <= hi and lo <= y <= hi): return False
    cx = min(max(x, lo + radius), hi - radius); cy = min(max(y, lo + radius), hi - radius)
    return math.hypot(x - cx, y - cy) <= radius
def sample(x, y, inset, radius):
    if not inside_square(x, y, inset, radius): return None
    for nx, ny, r in NODES:
        if math.hypot(x - nx, y - ny) <= r: return WHITE
    for a, b in LINES:
        if dist_segment(x, y, a, b) <= WIDTH / 2: return WHITE
    return BLUE
def png(size, inset, radius, opaque=False):
    ss = 3
    rows = []
    for py in range(size):
        row = bytearray([0])
        for px in range(size):
            r = g = b = a = 0
            for sy in range(ss):
                for sx in range(ss):
                    c = sample((px + (sx + .5) / ss) * 100 / size, (py + (sy + .5) / ss) * 100 / size, inset, radius)
                    if c is None and opaque: c = BLUE
                    if c is not None:
                        r += c[0]; g += c[1]; b += c[2]; a += 1
            n = ss * ss
            if a: row += bytes((r // a, g // a, b // a, 255 * a // n))
            else: row += bytes((0, 0, 0, 0))
        rows.append(bytes(row))
    def chunk(kind, data):
        return struct.pack('>I', len(data)) + kind + data + struct.pack('>I', zlib.crc32(kind + data) & 0xffffffff)
    raw = b''.join(rows)
    return b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', size, size, 8, 6, 0, 0, 0)) + chunk(b'IDAT', zlib.compress(raw, 9)) + chunk(b'IEND', b'')
open(OUT + '/icon-192.png', 'wb').write(png(192, 0, 22))
open(OUT + '/icon-512.png', 'wb').write(png(512, 0, 22))
# For a phone that cuts its own shape out of the icon: the picture well inside, the colour to the edge.
NODES = [(50 + (x - 50) * .68, 50 + (y - 49) * .68, r * .68) for x, y, r in NODES]
LINES = [((NODES[0][0], NODES[0][1]), (NODES[1][0], NODES[1][1])), ((NODES[0][0], NODES[0][1]), (NODES[2][0], NODES[2][1]))]
WIDTH *= .68
open(OUT + '/icon-maskable-512.png', 'wb').write(png(512, 0, 0, opaque=True))
open(OUT + '/apple-touch-icon.png', 'wb').write(png(180, 0, 0, opaque=True))

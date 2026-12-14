"""A small vector illustration. All colours and geometry live here."""


def gradient(name, stops, y=False):
    axis = 'x2="0%" y2="100%"' if y else 'x2="100%" y2="0%"'
    return (
        '<linearGradient id="'
        + name
        + '" '
        + axis
        + ">"
        + "".join(f'<stop offset="{offset}%" stop-color="#{color}"/>' for offset, color in stops)
        + "</linearGradient>"
    )


def stack():
    # A rounded square seen from above at a 28 degree elevation.
    face = "M -171 -9 L -19 -86 Q 0 -95 19 -86 L 171 -9 Q 189 0 171 9 L 19 86 Q 0 95 -19 86 L -171 9 Q -189 0 -171 -9 Z"
    side = "M -180 0 L -180 28 Q -180 34 -171 38 L -19 115 Q 0 125 19 115 L 171 38 Q 180 34 180 28 L 180 0 Z"
    edge = "M -180 0 Q -180 4.5 -171 9 L -19 86 Q 0 95 19 86 L 171 9 Q 180 4.5 180 0"
    layers = [
        ("build", 366, "454953", "242938", "191c25", "333843", "181b26", "0e1019", "090d18", "858994"),
        ("test", 283, "fff186", "ffdc23", "ffbe04", "ffb901", "f99902", "e28a00", "fdab01", "ffec69"),
        ("review", 200, "ff9392", "ff534b", "ff3735", "ff4e3e", "f42e26", "ca171e", "dd1e29", "ff9c81"),
        ("merge", 117, "5aa6ff", "186aff", "1248fa", "0d57ff", "0b36de", "051bb0", "112fcd", "73b5ff"),
    ]
    content = []
    defs = [
        """<filter id="floor-shadow" x="-60%" width="220%" y="-70%" height="260%"><feGaussianBlur stdDeviation="13"/></filter>
    <filter id="overhang" x="-30%" width="160%" y="-50%" height="210%"><feGaussianBlur stdDeviation="10"/></filter>
    <filter id="check-shadow" x="-40%" width="200%" y="-50%" height="220%"><feGaussianBlur stdDeviation="4"/></filter>
    <pattern id="grid" patternUnits="userSpaceOnUse" width="82" height="41.5" x="0" y="12">
       <path d="M0 0L82 41.5M82 0L0 41.5" stroke="#958d7f" stroke-opacity=".32" stroke-width=".8" fill="none"/>
    </pattern>
    <radialGradient id="grid-fade"><stop offset=".46" stop-color="white"/><stop offset="1" stop-color="black"/></radialGradient>
    <mask id="crop-grid"><ellipse cx="0" cy="266" rx="395" ry="309" fill="url(#grid-fade)"/></mask>
    <linearGradient id="shine" x1="20%" y1="0%" x2="72%" y2="100%"><stop stop-color="#fff" stop-opacity=".85"/><stop offset="1" stop-color="#fff" stop-opacity=".12"/></linearGradient>
    <linearGradient id="porcelain" x2="0" y2="1"><stop stop-color="#fff"/><stop offset="1" stop-color="#edf6ff"/></linearGradient>"""
    ]
    content.append(f'''<rect x="-395" y="-25" width="790" height="600" fill="url(#grid)" mask="url(#crop-grid)"/>
    <g fill="none" stroke="#877b68" stroke-width="1" opacity=".62">
      <path d="M-242 130 h12 m-6 -6 v12 M219 315 h12 m-6 -6 v12 M-161 458 h12 m-6 -6 v12 M137 41 h12 m-6 -6 v12"/>
      <path d="M -132 68V393 M132 68V393 M0 18V436" stroke-dasharray="4 5"/>
    </g>
    <path d="{face}" fill="#573e26" opacity=".23" transform="translate(9 414) scale(1.05 1.01)" filter="url(#floor-shadow)"/>
    <path d="{face}" fill="#2b2319" opacity=".29" transform="translate(0 402) scale(.96)" filter="url(#overhang)"/>''')
    for index, (name, y, tl, tm, tr, sl, sm, sr, sr2, highlight) in enumerate(layers):
        defs.append(
            gradient(
                "wall-" + name,
                [
                    (0, sm),
                    (1, sl),
                    (4, sl),
                    (45, sm),
                    (48, sl),
                    (49.4, sl),
                    (52.5, sr),
                    (85, sr2),
                    (98, sr2),
                    (100, sr),
                ],
            )
        )
        defs.append(
            f'<linearGradient id="top-{name}" x1="20%" y1="12%" x2="74%" y2="86%"><stop stop-color="#{tl}"/><stop offset=".56" stop-color="#{tm}"/><stop offset="1" stop-color="#{tr}"/></linearGradient>'
        )
        defs.append(f'<clipPath id="crop-{name}"><path d="{face}"/></clipPath>')
        s = f'''<g transform="translate(0 {y})"><path d="{side}" fill="url(#wall-{name})"/>
        <path d="{edge}" transform="translate(0 29)" stroke="#242434" opacity=".19" stroke-width="1.5" fill="none"/>
        <path d="{face}" fill="url(#top-{name})"/>
        <path d="{face}" fill="none" stroke="url(#shine)" stroke-width="1.7" transform="scale(.994 .99)"/>
        <path d="{edge}" stroke="#{highlight}" opacity=".72" stroke-width="1.8" fill="none"/>'''
        if index < 3:
            s += f'''<g clip-path="url(#crop-{name})"><path d="{face}" transform="translate(13 -30) scale(.96)" filter="url(#overhang)" fill="{"#472a17" if index == 1 else "#340929"}" opacity=".35"/></g>'''
        # Recessed slits in the right face and three status lamps in the left face.
        s += '<g transform="translate(108,53) skewY(-27)">'
        for i in range(7):
            s += f'<rect x="{i * 6}" y="0" width="2.6" height="12" rx="1.3" fill="#190c19" opacity=".32"/><path d="M{i * 6 + 3} 1v10" stroke="white" opacity=".24" stroke-width="1"/>'
        s += '</g><g transform="translate(-147 36) skewY(27)">'
        for i in range(3):
            s += f'<circle cx="{i * 10}" cy="0" r="2.35" fill="#fff" opacity="{[1, 0.76, 0.48][i]}"/>'
        s += "</g></g>"
        content.append(s)
    tick = "M -67 -5 Q -71 -8 -65 -12 L -48 -20 Q -44 -22 -39 -19 L -12 -3 L 46 -34 Q 51 -37 56 -34 L 73 -25 Q 78 -22 72 -18 L -8 26 Q -13 29 -18 26 Z"
    content.append(
        f'<g transform="translate(-2 118)"><path d="{tick}" fill="#00137e" transform="translate(0 5)" opacity=".72" filter="url(#check-shadow)"/>'
    )
    for i in range(8):
        content.append(f'<path d="{tick}" fill="#{("a6c4ff" if i < 6 else "deeaff")}" transform="translate(0 {-i})"/>')
    content.append(f'<path d="{tick}" fill="url(#porcelain)" transform="translate(0 -8)"/></g>')
    # Use external leads so labels stay readable over every layer.
    for caption, x, y, mx, my, end, direction in [
        ("Merge", 134, 154, 212, 98, 253, 1),
        ("Review", -128, 242, -194, 206, -260, -1),
        ("Tests", 144, 316, 218, 360, 260, 1),
        ("Code", -104, 420, -174, 453, -224, -1),
    ]:
        anchor = "end" if direction == 1 else "start"
        tx = end
        content.append(f'''<g><path d="M{x} {y} L{mx} {my} H{end}" stroke="#282b3a" stroke-width="1.25" fill="none"/>
        <circle cx="{x}" cy="{y}" r="4.3" fill="#202435" stroke="#fffdf8" stroke-width="2"/>
        <text x="{tx}" y="{my - 9}" text-anchor="{anchor}" fill="#313543" font-size="16.5" font-weight="550" font-family="ui-monospace,Consolas,monospace">{caption}</text></g>''')
    return (
        '<svg class="stack" viewBox="-310 -12 620 534" aria-hidden="true" focusable="false" xmlns="http://www.w3.org/2000/svg"><defs>'
        + "".join(defs)
        + "</defs>"
        + "".join(content)
        + "</svg>"
    )

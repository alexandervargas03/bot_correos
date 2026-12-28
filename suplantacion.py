"""
Suplantación de TUS dominios de confianza.

El detector ya conocía marcas famosas (bcp, paypal…). Aquí se protegen tus proveedores, clientes y tu propio
dominio: si llega un correo de `proveed0r.com` y `proveedor.com` está en dominios_confiables.txt, se marca.
Detecta letras cambiadas (0 por o, rn por m, vv por w…), una letra de más o de menos, y el mismo nombre con
una terminación de riesgo (`proveedor.xyz`).
"""
TLD_RIESGO = {"xyz", "top", "click", "tk", "ml", "ga", "cf", "gq", "work", "zip"}
_HOMOGLIFOS = (("rn", "m"), ("vv", "w"), ("cl", "d"), ("0", "o"), ("1", "l"), ("3", "e"), ("5", "s"), ("|", "l"))


def normalizar(etiqueta):
    """Reduce un nombre a su forma «visual»: 'micr0s0ft' y 'rnicrosoft' → 'microsoft'."""
    e = etiqueta.lower().replace("-", "")
    for falso, real in _HOMOGLIFOS:
        e = e.replace(falso, real)
    return e


def _distancia(a, b):
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        act = [i]
        for j, cb in enumerate(b, 1):
            act.append(min(prev[j] + 1, act[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = act
    return prev[-1]


def parecidos(dom_remitente, confiables, base_de, etiqueta_de):
    """Dominios confiables a los que se parece `dom_remitente` sin ser ninguno de ellos.
    base_de / etiqueta_de: funciones del detector (dominio base y su nombre sin terminación)."""
    base = base_de(dom_remitente)
    if not base or base in confiables:
        return []
    et = etiqueta_de(dom_remitente)
    tld = base.rsplit(".", 1)[-1]
    hallados = []
    for c in sorted(confiables):
        et_c = etiqueta_de(c)
        if len(et_c) < 5 or base_de(c) == base:
            continue
        n_r, n_c = normalizar(et), normalizar(et_c)
        if et == et_c:
            if tld in TLD_RIESGO:  # mismo nombre con una terminación de riesgo
                hallados.append(c)
        elif n_r == n_c or (len(n_c) >= 6 and _distancia(n_r, n_c) <= 1):
            hallados.append(c)
    return hallados

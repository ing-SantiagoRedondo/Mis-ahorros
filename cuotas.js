// Todo se maneja en miles de pesos para evitar decimales
const azar = (a, b) => a + Math.floor(Math.random() * (b - a + 1));
const falla = m => { throw Object.assign(new Error(m), { status: 400 }); };
const miles = v => { const n = Number(v); if (!Number.isInteger(n / 1000) || n < 1000 || n > 1e9) falla('Usa valores en miles (ej. 50000).'); return n / 1000; };
const cantidadValida = v => { const n = Number(v); if (!Number.isInteger(n) || n < 1 || n > 2000) falla('La cantidad debe estar entre 1 y 2000 cuotas.'); return n; };

export function crearCuotas({ modo, meta, valor, cantidad }) {
  let c;
  if (modo === 'fijas') {
    const t = miles(meta), v = miles(valor), n = cantidadValida(Math.ceil(t / v));
    c = Array.from({ length: n }, (_, i) => Math.min(v, t - v * i));
  } else if (modo === 'azar-libre') {
    c = Array.from({ length: cantidadValida(cantidad) }, () => azar(1, 100));
  } else if (modo === 'azar-meta') {
    const t = miles(meta), n = cantidadValida(cantidad);
    if (t < n || t > n * 100) falla(`Para esa meta necesitas entre ${Math.ceil(t / 100)} y ${Math.min(t, 2000)} cuotas.`);
    c = Array.from({ length: n }, () => azar(1, 100));
    let dif = t - c.reduce((a, b) => a + b, 0);
    while (dif !== 0) {
      const i = azar(0, n - 1), paso = Math.sign(dif);
      if (c[i] + paso >= 1 && c[i] + paso <= 100) { c[i] += paso; dif -= paso; }
    }
  } else if (modo === 'reto') {
    const base = miles(valor);
    c = Array.from({ length: 52 }, (_, i) => base * (i + 1));
    if (base > 1000) falla('El valor inicial es demasiado alto.');
  } else falla('Modo no válido.');
  return c.map(x => x * 1000);
}

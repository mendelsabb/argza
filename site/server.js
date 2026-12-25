// argza hero: a 2U rack server, ray-marched in a fragment shader (no libraries, nothing loaded).
(function () {
  const canvas = document.getElementById('server');
  if (!canvas) return;
  const gl = canvas.getContext('webgl', { alpha: true, premultipliedAlpha: true, antialias: false });
  if (!gl) { canvas.closest('.stage3d').classList.add('nogl'); return; }

  const vs = 'attribute vec2 a;void main(){gl_Position=vec4(a,0.,1.);}';
  const fs = `
precision highp float;
uniform vec2 uRes; uniform float uTime; uniform vec2 uRot; uniform float uScan;
const vec3 B = vec3(1.32, 0.29, 0.92);
mat2 rot(float a){float c=cos(a),s=sin(a);return mat2(c,-s,s,c);}
float sdRB(vec3 p, vec3 b, float r){vec3 q=abs(p)-b+r;return length(max(q,0.))+min(max(q.x,max(q.y,q.z)),0.)-r;}
float sdB2(vec2 p, vec2 b){vec2 q=abs(p)-b;return length(max(q,0.))+min(max(q.x,q.y),0.);}
float hash(float n){return fract(sin(n*91.345)*47453.5453);}
vec3 toObj(vec3 p){ p.yz*=rot(uRot.y); p.xz*=rot(uRot.x); return p; }

// x = distance, y = material (1 chassis, 2 drive caddy, 3 LED on, 4 LED off, 5 dark recess)
vec2 map(vec3 wp){
  vec3 p = toObj(wp);
  float d = sdRB(p, B, 0.05);
  vec2 res = vec2(d, 1.);
  vec3 f = p - vec3(0., 0., B.z);

  // top seam
  d = max(d, -sdRB(vec3(p.x, p.y-B.y, p.z+0.34), vec3(B.x+0.2, 0.012, 0.012), 0.008));
  // front bezel recess for the bays
  float bezel = sdRB(f - vec3(-0.36, 0., 0.), vec3(0.82, 0.255, 0.035), 0.02);
  d = max(d, -bezel);
  res.x = d;

  // drive bays: 5 across, 2 rows
  float cell = 0.322;
  float id = clamp(floor((f.x + 0.36) / cell + 0.5), -2., 2.);
  float qx = f.x + 0.36 - id * cell;
  float row = f.y > 0. ? 1. : 0.;
  float qy = abs(f.y) - 0.122;
  float slot = sdRB(vec3(qx, qy, f.z + 0.035), vec3(0.148, 0.104, 0.06), 0.012);
  d = max(d, -slot);
  res.x = d;
  float cad = sdRB(vec3(qx, qy, f.z + 0.058), vec3(0.138, 0.094, 0.03), 0.012);
  // caddy grille: short horizontal slots on the left part
  float gy = qy - clamp(floor(qy / 0.034 + 0.5), -2., 2.) * 0.034;
  cad = max(cad, -sdRB(vec3(qx + 0.03, gy, f.z + 0.03), vec3(0.08, 0.008, 0.02), 0.004));
  if (cad < res.x) res = vec2(cad, 2.);
  // a status light per drive
  float on = step(0.18, hash(id * 7.1 + row * 3.3));
  float led = length(vec3(qx - 0.112, qy - 0.068, f.z + 0.03)) - 0.0105;
  if (led < res.x) res = vec2(led, on > .5 ? 3. : 4.);

  // right side: vent slits
  float vy = f.y - clamp(floor(f.y / 0.05 + 0.5), -4., 4.) * 0.05;
  float vent = sdRB(vec3(f.x - 0.93, vy, f.z), vec3(0.25, 0.0095, 0.03), 0.006);
  if (-vent > res.x) res = vec2(-vent, 5.);
  res.x = max(res.x, -vent);
  // power light
  float pled = length(vec3(f.x - 0.6, f.y - 0.205, f.z - 0.002)) - 0.016;
  if (pled < res.x) res = vec2(pled, 3.);
  return res;
}

vec3 calcN(vec3 p){
  vec2 e = vec2(0.0008, 0.);
  return normalize(vec3(map(p+e.xyy).x-map(p-e.xyy).x, map(p+e.yxy).x-map(p-e.yxy).x, map(p+e.yyx).x-map(p-e.yyx).x));
}
float shadow(vec3 ro, vec3 rd){
  float r = 1., t = 0.02;
  for (int i = 0; i < 40; i++){ float h = map(ro + rd*t).x; r = min(r, 10.*h/t); t += clamp(h, 0.01, 0.2); if (r < 0.001 || t > 4.) break; }
  return clamp(r, 0., 1.);
}
float ao(vec3 p, vec3 n){
  float o = 0., s = 1.;
  for (int i = 1; i <= 5; i++){ float h = 0.02*float(i); o += (h - map(p + n*h).x) * s; s *= .7; }
  return clamp(1. - 3.*o, 0., 1.);
}
// a dark photo studio: a big soft box above, a strip light on each side, faint green bounce
vec3 env(vec3 d){
  vec3 c = vec3(0.006, 0.007, 0.008) + vec3(0.015, 0.017, 0.02) * max(d.y, 0.);
  c += vec3(2.2) * smoothstep(0.9, 0.985, d.y) * smoothstep(0.3, 0.05, abs(d.x + 0.25)) * smoothstep(0.6, 0.2, abs(d.z + 0.1));
  c += vec3(0.16, 0.17, 0.19) * smoothstep(0.5, 0.95, d.y);
  c += vec3(1.3, 1.35, 1.45) * smoothstep(0.07, 0.0, abs(d.x + 0.86)) * smoothstep(-0.15, 0.3, d.y);
  c += vec3(0.6, 0.65, 0.7) * smoothstep(0.05, 0.0, abs(d.x - 0.93)) * smoothstep(0.05, 0.4, d.y);
  c += vec3(0.02, 0.12, 0.08) * smoothstep(0.0, -0.7, d.y);
  return c;
}

void main(){
  vec2 uv = (gl_FragCoord.xy - 0.5*uRes) / uRes.y;
  vec3 ro = vec3(0., 1.9, 8.2);
  vec3 ta = vec3(0., -0.02, 0.);
  vec3 ww = normalize(ta - ro), uu = normalize(cross(ww, vec3(0,1,0))), vv = cross(uu, ww);
  vec3 rd = normalize(uv.x*uu + uv.y*vv + 2.45*ww);

  float t = 0., m = 0., minD = 1e3, tMin = 0.;
  for (int i = 0; i < 200; i++){
    vec2 h = map(ro + rd*t);
    if (h.x < minD) { minD = h.x; tMin = t; }
    if (h.x < 0.0004) { m = h.y; break; }
    t += h.x * 0.85;
    if (t > 16.) break;
  }

  float scanY = uScan;
  vec3 col = vec3(0.); float alpha = 0.;
  vec3 key = normalize(vec3(-0.55, 0.9, 0.45));
  vec3 green = vec3(0.40, 1.0, 0.75);

  if (m > 0.) {
    vec3 p = ro + rd*t, n = calcN(p), v = -rd, r = reflect(rd, n);
    vec3 op = toObj(p);
    float occ = ao(p, n), sh = shadow(p + n*0.002, key);
    float fre = pow(1. - max(dot(n, v), 0.), 5.);
    vec3 alb = vec3(0.016, 0.017, 0.019); float spec = 0.75; float gloss = 140.;
    if (m == 2.) { alb = vec3(0.007, 0.0075, 0.008); spec = 0.4; gloss = 60.; }
    if (m == 5.) { alb = vec3(0.004); spec = 0.05; }
    if (m == 1. && n.y > 0.9) { alb *= 0.92 + 0.16 * hash(floor(op.z * 260.)); }   // brushed top
    float dif = max(dot(n, key), 0.) * sh;
    vec3 h = normalize(key + v);
    col = alb * (dif * 1.6 + 0.35 * occ);
    col += env(r) * mix(0.045, 0.9, fre) * spec * occ;
    col += vec3(1.) * pow(max(dot(n, h), 0.), gloss) * sh * spec * 0.6;
    if (m == 3.) { col = vec3(0.18, 0.95, 0.62) * (0.55 + 0.2 * sin(uTime * 2. + op.x * 9.)); }
    if (m == 4.) { col = vec3(0.03, 0.04, 0.035) + env(r) * 0.2; }
    // the scan line wraps the chassis where the sheet cuts it
    float line = exp(-abs(op.y - scanY) * 140.);
    col += green * line * 0.9;
    col += green * exp(-abs(op.y - scanY) * 18.) * 0.025;
    alpha = 1.;
  }

  // floor: soft contact shadow + green spill (transparent everywhere else)
  float fy = -B.y - 0.34;
  if (rd.y < 0.) {
    float tf = (fy - ro.y) / rd.y;
    if (m == 0. || tf < t) {
      vec3 fp = ro + rd*tf;
      vec2 fx = fp.xz * rot(uRot.x);                 // footprint follows the turn, not the tilt
      float fd = sdB2(fx, B.xz - 0.08) - 0.08;
      // two layers, like a real photo: a tight dark contact shadow and a wide soft one
      float contact = 1. - smoothstep(-0.25, 0.12, fd);
      float soft = 1. - smoothstep(-0.6, 0.9, fd);
      float a = contact * 0.55 + soft * 0.35;
      col = col * (1. - a); alpha = max(alpha, a);
    }
  }

  // where the scan line meets the outline, a soft glow hugs the edge (never a slab in the air)
  if (m == 0.) {
    float oy = toObj(ro + rd*tMin).y;
    float halo = exp(-minD * 26.) * exp(-abs(oy - scanY) * 38.) * 0.55;
    vec3 g = green * halo;
    col += g; alpha = max(alpha, min(1., halo));
  }

  // fade light and shadow before the canvas edge so nothing is cut off
  float edge = smoothstep(0.5 * uRes.x / uRes.y, 0.3 * uRes.x / uRes.y, abs(uv.x)) * smoothstep(0.5, 0.32, abs(uv.y));
  if (m == 0.) { col *= edge; alpha *= edge; }
  col = col * (2.51*col + 0.03) / (col * (2.43*col + 0.59) + 0.14);   // ACES
  col = pow(clamp(col, 0., 1.), vec3(1. / 2.2));
  gl_FragColor = vec4(col, clamp(alpha, 0., 1.));
}`;

  function sh(type, src) {
    const s = gl.createShader(type); gl.shaderSource(s, src); gl.compileShader(s);
    if (!gl.getShaderParameter(s, gl.COMPILE_STATUS)) { console.error(gl.getShaderInfoLog(s)); return null; }
    return s;
  }
  const prog = gl.createProgram();
  const v = sh(gl.VERTEX_SHADER, vs), f = sh(gl.FRAGMENT_SHADER, fs);
  if (!v || !f) { canvas.closest('.stage3d').classList.add('nogl'); return; }
  gl.attachShader(prog, v); gl.attachShader(prog, f); gl.linkProgram(prog); gl.useProgram(prog);
  const buf = gl.createBuffer(); gl.bindBuffer(gl.ARRAY_BUFFER, buf);
  gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1,-1, 3,-1, -1,3]), gl.STATIC_DRAW);
  const loc = gl.getAttribLocation(prog, 'a'); gl.enableVertexAttribArray(loc); gl.vertexAttribPointer(loc, 2, gl.FLOAT, false, 0, 0);
  const U = n => gl.getUniformLocation(prog, n);
  const uRes = U('uRes'), uTime = U('uTime'), uRot = U('uRot'), uScan = U('uScan');

  function size() {
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const r = canvas.getBoundingClientRect();
    canvas.width = Math.round(r.width * dpr); canvas.height = Math.round(r.height * dpr);
    gl.viewport(0, 0, canvas.width, canvas.height);
  }
  new ResizeObserver(size).observe(canvas); size();

  const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;
  const q = new URLSearchParams(location.search), fixedT = q.has('t') ? +q.get('t') : null;
  let yaw = -0.55, pitch = 0.0, dragYaw = 0, dragPitch = 0, drag = null, visible = true, t0 = performance.now();
  canvas.addEventListener('pointerdown', e => { drag = { x: e.clientX, y: e.clientY, a: dragYaw, b: dragPitch }; canvas.setPointerCapture(e.pointerId); });
  canvas.addEventListener('pointermove', e => {
    if (!drag) return;
    dragYaw = drag.a + (e.clientX - drag.x) * 0.008;
    dragPitch = Math.max(-0.35, Math.min(0.25, drag.b + (e.clientY - drag.y) * 0.004));
  });
  const end = () => { drag = null; };
  canvas.addEventListener('pointerup', end); canvas.addEventListener('pointercancel', end);
  new IntersectionObserver(es => { visible = es[0].isIntersecting; }).observe(canvas);

  function frame(now) {
    const t = fixedT !== null ? fixedT : (now - t0) / 1000;
    if (!drag) { dragYaw *= 0.95; dragPitch *= 0.95; }     // eases back after a drag
    const autoYaw = reduce ? 0 : Math.sin(t * 0.25) * 0.38;
    const scan = reduce ? 0.05 : Math.sin(t * 0.9) * 0.23;
    if (visible || reduce) {
      gl.uniform2f(uRes, canvas.width, canvas.height);
      gl.uniform1f(uTime, t);
      gl.uniform2f(uRot, yaw + autoYaw + dragYaw, pitch + dragPitch);
      gl.uniform1f(uScan, scan);
      gl.drawArrays(gl.TRIANGLES, 0, 3);
    }
    if (!reduce || drag) requestAnimationFrame(frame);
  }
  requestAnimationFrame(frame);
  if (reduce) canvas.addEventListener('pointermove', () => requestAnimationFrame(frame));
})();

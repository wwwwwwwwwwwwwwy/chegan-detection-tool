/* ============================================================
   icon-motion.js · 逆向 Argus（Ray-lea/Argus，GPUI）的图标悬停动效
   ------------------------------------------------------------
   来源：src-gpui/src/frontend/icon_motion.rs（开源仓库 main 分支）
   - 指针进入控件时播放一次、不循环；离开不打断，播完回到原位。
   - there_and_back(t) = sin(π * cubic-bezier(0.33, 1, 0.68, 1, t))
   - Pop：scale = 1 + 0.14 * there_and_back(t)，320ms（默认动作）
   - Swing(deg)：rotate = deg * there_and_back(t)，460ms
   - Spin(deg)：rotate = deg * (1 - cubic-bezier(0.33, 0, 0.1, 1, t))，420ms
     （|deg| >= 180 时 620ms）
   - Nudge(x, y)：translate(x,y) * there_and_back(t)，420ms
   - Blink：scaleY = 1 - 0.82 * sin(π t)，240ms
   - 系统开启“减少动态效果”时不播放。
   本应用的侧栏图标在 Argus 中都是默认 Pop（进程/性能/服务/启动/连接/
   历史里除 ServicesIcon=swing12°、HistoryIcon=swing-40° 外均为 Pop）；
   顶栏设置齿轮按其自身对称阶数 Spin(-45°)（Argus 六齿齿轮为 -60°）。
   ============================================================ */
(function () {
  'use strict';

  var PI = Math.PI;

  /* 与 Argus theme.rs 相同的 CSS cubic-bezier 求解（24 次二分）。 */
  function bezier(x1, y1, x2, y2, t) {
    t = Math.max(0, Math.min(1, t));
    function curve(a, b, s) {
      var u = 1 - s;
      return 3 * u * u * s * a + 3 * u * s * s * b + s * s * s;
    }
    var low = 0, high = 1, mid;
    for (var i = 0; i < 24; i++) {
      mid = (low + high) / 2;
      if (curve(x1, x2, mid) < t) low = mid; else high = mid;
    }
    return curve(y1, y2, (low + high) / 2);
  }
  function easeEnter(t) { return bezier(0.33, 1, 0.68, 1, t); }
  function easeMove(t) { return bezier(0.33, 0, 0.1, 1, t); }
  function thereAndBack(t) { return Math.sin(PI * easeEnter(t)); }

  var MOTIONS = {
    pop: { type: 'pop', duration: 320 },
    swing12: { type: 'swing', deg: 12, duration: 460 },
    swingNeg12: { type: 'swing', deg: -12, duration: 460 },
    swingNeg40: { type: 'swing', deg: -40, duration: 460 },
    spinNeg45: { type: 'spin', deg: -45, duration: 420 },
    refresh: { type: 'spin', deg: -360, duration: 620 },
    nudgeUp: { type: 'nudge', x: 0, y: -2, duration: 420 }
  };

  var SAMPLES = 32;
  var frameCache = {};

  function framesFor(motion) {
    var key = motion.type + ':' + (motion.deg || 0) + ':' + (motion.x || 0) + ':' + (motion.y || 0);
    if (frameCache[key]) return frameCache[key];
    var frames = [];
    for (var i = 0; i <= SAMPLES; i++) {
      var t = i / SAMPLES;
      var transform = 'none';
      if (motion.type === 'pop') {
        var s = 1 + 0.14 * thereAndBack(t);
        if (i === 0 || i === SAMPLES) s = 1;
        transform = 'scale(' + s.toFixed(4) + ')';
      } else if (motion.type === 'swing') {
        var a = motion.deg * thereAndBack(t);
        if (i === 0 || i === SAMPLES) a = 0;
        transform = 'rotate(' + a.toFixed(3) + 'deg)';
      } else if (motion.type === 'spin') {
        var r = motion.deg * (1 - easeMove(t));
        if (i === SAMPLES) r = 0;
        transform = 'rotate(' + r.toFixed(3) + 'deg)';
      } else if (motion.type === 'nudge') {
        var far = thereAndBack(t);
        if (i === 0 || i === SAMPLES) far = 0;
        transform = 'translate(' + (motion.x * far).toFixed(2) + 'px,' + (motion.y * far).toFixed(2) + 'px)';
      } else if (motion.type === 'blink') {
        var sy = 1 - 0.82 * Math.sin(PI * t);
        if (i === 0 || i === SAMPLES) sy = 1;
        transform = 'scaleY(' + sy.toFixed(4) + ')';
      }
      frames.push({ transform: transform });
    }
    frameCache[key] = frames;
    return frames;
  }

  /* 每个控件的图标动作：与 Argus 的形状分类一致，侧栏默认 Pop。
     服务型杠铃/历史类才 Swing；这里侧栏六项在 Argus 对应图标里除
     服务/历史外都是 Pop，保持统一、只用设置齿轮做对称旋转。 */
  var RULES = [
    { selector: '.tabs .tab', motion: 'pop' },
    { selector: '#btnSettings', motion: 'spinNeg45' }
  ];

  function reducedMotion() {
    try {
      return window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    } catch (e) { return false; }
  }

  var active = new WeakMap();

  function play(icon, motionName) {
    if (!icon || typeof icon.animate !== 'function') return;
    if (reducedMotion()) return;
    var motion = MOTIONS[motionName] || MOTIONS.pop;
    var prev = active.get(icon);
    if (prev) {
      try { prev.cancel(); } catch (e) {}
    }
    try {
      var anim = icon.animate(framesFor(motion), {
        duration: motion.duration,
        easing: 'linear',
        iterations: 1,
        fill: 'none'
      });
      active.set(icon, anim);
    } catch (e) {}
  }

  function bind() {
    for (var i = 0; i < RULES.length; i++) {
      var rule = RULES[i];
      var controls = document.querySelectorAll(rule.selector);
      for (var j = 0; j < controls.length; j++) {
        (function (control, motionName) {
          var icon = control.querySelector('svg');
          if (!icon) return;
          icon.classList.add('icon-motion');
          control.addEventListener('pointerenter', function (e) {
            if (e.pointerType && e.pointerType !== 'mouse' && e.pointerType !== 'pen') return;
            play(icon, motionName);
          });
        })(controls[j], rule.motion);
      }
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', bind);
  } else {
    bind();
  }
})();

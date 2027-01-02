/* ============================================================
   icon-motion.js · 按 Argus（Ray-lea/Argus，GPUI）的动效框架做的
   逐图标“语义动效”：每个图标的动作来自它自己画的是什么，而不是
   统一弹一下。
   ------------------------------------------------------------
   来自 Argus icon_motion.rs 的基础（保留）：
   - 指针进入控件播放一次、不循环；离开不打断，播完回原位；重入重播；
     系统开启“减少动态效果”时不播放。
   - there_and_back(t) = sin(π · cubic-bezier(.33,1,.68,1,t))（Argus 默认曲线）
   - 缓动：ease_enter = cubic-bezier(.33,1,.68,1)；
           ease_move  = cubic-bezier(.33,0,.1,1)（Argus Spin 用）；
           ease_out   = cubic-bezier(.1,.9,.2,1)（Argus 出场曲线）；
           bezier(.34,1.56,.64,1)（Argus Enter 的回弹曲线）。
   - Argus 的内置动作：Pop（scale 1→1.14→1, 320ms）、Spin（420/620ms）、
     Swing（460ms）、Nudge（420ms）、Blink（240ms）。
   本应用每个侧栏图标按“画的是什么”选专属动作：
     proc   心跳/监测波形  → 心电图描线：线从左到右重新画出一次（420ms）
     net    地球/经纬线    → 地球自转一周：Spin(360°)（620ms，ResetIcon 同款）
     art    三层堆叠       → 上下层错开再合拢：上层上移、下层下移再复位（420ms）
     alert  铃铛           → 绕顶部吊点阻尼摆动（正 15° 逐次衰减，560ms）
     rules  盾牌 + 对勾    → 盾牌轻鼓一下，对勾描出来（380ms）
     ransom 挂锁           → 锁梁抬起再“咔”地扣回（460ms，回弹曲线）
     baseline 体检板+对勾  → 对勾重新描出，板子轻鼓（420ms）
     startup 进门箭头      → 箭头向右滑入再回位，门框不动（440ms）
     harden 盾牌 + 加号    → 盾牌轻鼓一下，加号重新描出（420ms）
     vmlab  终端屏幕 >_    → 提示符 >_ 重新描出（敲命令），屏幕不抖（420ms）
     gear   六/八角齿轮    → 自身对称阶数旋转回正 Spin(-45°)（420ms）
   ============================================================ */
(function () {
  'use strict';

  var PI = Math.PI;
  var SAMPLES = 32;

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
  function easeOut(t) { return bezier(0.1, 0.9, 0.2, 1, t); }
  function thereAndBack(t) { return Math.sin(PI * easeEnter(t)); }
  var EASE_OUT = 'cubic-bezier(0.1, 0.9, 0.2, 1)';
  var EASE_BACK = 'cubic-bezier(0.34, 1.56, 0.64, 1)';

  function reducedMotion() {
    try {
      return window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    } catch (e) { return false; }
  }
  function supports() {
    return typeof Element !== 'undefined' && typeof Element.prototype.animate === 'function';
  }
  function run(el, frames, opts) {
    try { return el.animate(frames, opts); } catch (e) { return null; }
  }
  function spinFrames(deg, duration) {
    var frames = [];
    for (var i = 0; i <= SAMPLES; i++) {
      var t = i / SAMPLES;
      var r = (i === SAMPLES) ? 0 : deg * (1 - easeMove(t));
      frames.push({ transform: 'rotate(' + r.toFixed(3) + 'deg)' });
    }
    return frames;
  }
  function popFrames(amount, duration) {
    var frames = [];
    for (var i = 0; i <= SAMPLES; i++) {
      var t = i / SAMPLES;
      var s = (i === 0 || i === SAMPLES) ? 1 : 1 + amount * thereAndBack(t);
      frames.push({ transform: 'scale(' + s.toFixed(4) + ')' });
    }
    return frames;
  }
  function prepDraw(path) {
    try {
      path.setAttribute('pathLength', '1');
      path.style.strokeDasharray = '1';
      path.style.strokeDashoffset = '0';
    } catch (e) {}
  }

  /* 逐图标动作：返回本次启动的 Animation 数组。 */
  var MOTIONS = {
    /* 心跳/监测波形：重新描一遍心电波（ECG sweep）。 */
    proc: function (icon) {
      var p = icon.querySelector('path');
      if (!p) return [];
      prepDraw(p);
      var a = run(p, [
        { strokeDashoffset: '1' },
        { strokeDashoffset: '0' }
      ], { duration: 420, easing: EASE_OUT, fill: 'none' });
      return a ? [a] : [];
    },

    /* 地球/经纬线：自转一整圈（Argus ResetIcon 的 Spin(360°) 620ms）。 */
    net: function (icon) {
      var a = run(icon, spinFrames(360, 620), { duration: 620, easing: 'linear', fill: 'none' });
      return a ? [a] : [];
    },

    /* 三层堆叠：上层微抬、下层微落，再合拢回原位。 */
    art: function (icon) {
      var paths = icon.querySelectorAll('path');
      if (paths.length < 2) return [];
      var offs = [-2.4, 1.8];
      var out = [];
      for (var k = 0; k < 2; k++) {
        (function (p, off) {
          var frames = [];
          for (var i = 0; i <= SAMPLES; i++) {
            var t = i / SAMPLES;
            var y = (i === 0 || i === SAMPLES) ? 0 : off * thereAndBack(t);
            frames.push({ transform: 'translateY(' + y.toFixed(3) + 'px)' });
          }
          var a = run(p, frames, { duration: 420, easing: 'linear', fill: 'none' });
          if (a) out.push(a);
        })(paths[k], offs[k]);
      }
      return out;
    },

    /* 铃铛：绕顶部吊点做一次带衰减的摆动。 */
    alert: function (icon) {
      try { icon.style.transformOrigin = '50% 6%'; } catch (e) {}
      var frames = [];
      for (var i = 0; i <= SAMPLES; i++) {
        var t = i / SAMPLES;
        var angle = (i === 0 || i === SAMPLES) ? 0 : 16 * Math.sin(2 * PI * 1.75 * t) * Math.pow(1 - t, 0.8);
        frames.push({ transform: 'rotate(' + angle.toFixed(3) + 'deg)' });
      }
      var a = run(icon, frames, { duration: 560, easing: 'linear', fill: 'none' });
      return a ? [a] : [];
    },

    /* 盾牌 + 对勾：对勾重新描出来，盾牌轻轻鼓一下。 */
    rules: function (icon) {
      var paths = icon.querySelectorAll('path');
      var out = [];
      if (paths.length >= 2) {
        prepDraw(paths[1]);
        var check = run(paths[1], [
          { strokeDashoffset: '1' },
          { strokeDashoffset: '0' }
        ], { duration: 380, delay: 40, easing: EASE_OUT, fill: 'backwards' });
        if (check) out.push(check);
      }
      var pop = run(icon, popFrames(0.05), { duration: 420, easing: 'linear', fill: 'none' });
      if (pop) out.push(pop);
      return out;
    },

    /* 挂锁：锁梁先抬起，再用回弹曲线“咔”地扣回；锁体不动。 */
    ransom: function (icon) {
      var shackle = icon.querySelector('path');
      if (!shackle) return [];
      var a = run(shackle, [
        { transform: 'translateY(0px)', easing: EASE_OUT },
        { offset: 0.44, transform: 'translateY(-2.3px)', easing: EASE_BACK },
        { offset: 1, transform: 'translateY(0px)' }
      ], { duration: 460, fill: 'none' });
      return a ? [a] : [];
    },

    /* 体检板 + 对勾：对勾重新描出，体检板轻轻抬起再落下。 */
    baseline: function (icon) {
      var paths = icon.querySelectorAll('path');
      var out = [];
      if (paths.length >= 3) {
        var check = paths[paths.length - 1];
        prepDraw(check);
        var a = run(check, [
          { strokeDashoffset: '1' },
          { strokeDashoffset: '0' }
        ], { duration: 400, delay: 50, easing: EASE_OUT, fill: 'backwards' });
        if (a) out.push(a);
      }
      var pop = run(icon, popFrames(0.06), { duration: 420, easing: 'linear', fill: 'none' });
      if (pop) out.push(pop);
      return out;
    },

    /* 进门箭头：门框不动，箭头向右滑入一段再回到原位。 */
    startup: function (icon) {
      var paths = icon.querySelectorAll('path');
      if (paths.length < 3) return [];
      var out = [];
      for (var k = 1; k <= 2; k++) {
        (function (p) {
          var frames = [];
          for (var i = 0; i <= SAMPLES; i++) {
            var t = i / SAMPLES;
            var x = (i === 0 || i === SAMPLES) ? 0 : 2.2 * thereAndBack(t);
            frames.push({ transform: 'translateX(' + x.toFixed(3) + 'px)' });
          }
          var a = run(p, frames, { duration: 440, easing: 'linear', fill: 'none' });
          if (a) out.push(a);
        })(paths[k]);
      }
      return out;
    },

    /* 安全加固：盾牌轻鼓一下，盾牌里的加号重新描出来（像加了一道防护）。 */
    harden: function (icon) {
      var paths = icon.querySelectorAll('path');
      var out = [];
      if (paths.length >= 2) {
        prepDraw(paths[1]);
        var plus = run(paths[1], [
          { strokeDashoffset: '1' },
          { strokeDashoffset: '0' }
        ], { duration: 400, delay: 40, easing: EASE_OUT, fill: 'backwards' });
        if (plus) out.push(plus);
      }
      var pop = run(icon, popFrames(0.06), { duration: 420, easing: 'linear', fill: 'none' });
      if (pop) out.push(pop);
      return out;
    },

    /* 诱捕沙箱：终端里把提示符 >_ 重新敲出来（描线出现），屏幕不抖。
       注意图标里屏幕是 <rect>、不是 <path> —— querySelectorAll('path') 只有 2 个：
       [底边线, 提示符 >_]，提示符要取最后一个，别按 3 个 path 判断。 */
    vmlab: function (icon) {
      var paths = icon.querySelectorAll('path');
      var out = [];
      if (paths.length >= 2) {
        var prompt = paths[paths.length - 1];
        prepDraw(prompt);
        var typed = run(prompt, [
          { strokeDashoffset: '1' },
          { strokeDashoffset: '0' }
        ], { duration: 420, delay: 50, easing: EASE_OUT, fill: 'backwards' });
        if (typed) out.push(typed);
      }
      var pop = run(icon, popFrames(0.04), { duration: 380, easing: 'linear', fill: 'none' });
      if (pop) out.push(pop);
      return out;
    },

    /* 顶栏设置齿轮：按自身 8 齿对称性 Spin(-45°) 420ms（Argus 六齿为 -60°）。 */
    gear: function (icon) {
      var a = run(icon, spinFrames(-45, 420), { duration: 420, easing: 'linear', fill: 'none' });
      return a ? [a] : [];
    }
  };

  var playing = new WeakMap();

  function trigger(control, key) {
    if (!supports() || reducedMotion()) return;
    var icon = control.querySelector('svg');
    if (!icon) return;
    var prev = playing.get(control);
    if (prev) {
      for (var i = 0; i < prev.length; i++) {
        try { prev[i].cancel(); } catch (e) {}
      }
    }
    var fn = MOTIONS[key];
    if (!fn) return;
    var anims = fn(icon) || [];
    playing.set(control, anims);
  }

  function bind() {
    var tabs = document.querySelectorAll('.tabs .tab[data-tab]');
    for (var i = 0; i < tabs.length; i++) {
      (function (control) {
        var key = control.getAttribute('data-tab');
        if (!MOTIONS[key]) return;
        var icon = control.querySelector('svg');
        if (!icon) return;
        icon.classList.add('icon-motion');
        control.addEventListener('pointerenter', function (e) {
          if (e.pointerType && e.pointerType !== 'mouse' && e.pointerType !== 'pen') return;
          trigger(control, key);
        });
      })(tabs[i]);
    }
    var gear = document.getElementById('btnSettings');
    if (gear) {
      var gicon = gear.querySelector('svg');
      if (gicon) {
        gicon.classList.add('icon-motion');
        gear.addEventListener('pointerenter', function (e) {
          if (e.pointerType && e.pointerType !== 'mouse' && e.pointerType !== 'pen') return;
          trigger(gear, 'gear');
        });
      }
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', bind);
  } else {
    bind();
  }
})();

/* ============================================================
   guardpages.js · 一键体检 + 启动与登录项（2026-12-22）
   ------------------------------------------------------------
   与 app.js / features.js 共用全局作用域（普通 script）：
   · 一键体检：GET /api/sysaudit/status，POST /api/sysaudit/{run,fix,fix_all,undo}、/api/baseline/export
   · 启动与登录项：GET /api/startup/list，POST /api/startup/{toggle,restore_all}
   只读渲染走 esc()，所有用户可见文本都经转义；写操作全部走 api()（带会话令牌）。
   ============================================================ */
(function () {
  'use strict';

  const q = (s) => document.querySelector(s);
  const qa = (s) => Array.from(document.querySelectorAll(s));
  const esc = (s) => String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[c]));
  const clip = (s, n) => {
    s = String(s == null ? '' : s);
    return s.length > n ? s.slice(0, n - 1) + '…' : s;
  };
  function isPlain() {
    try { return typeof LANG === 'undefined' || LANG !== 'pro'; } catch (e) { return true; }
  }
  function TX(plain, pro) { return isPlain() ? plain : pro; }
  function activeTab() {
    const t = q('.tab.active');
    return t ? (t.dataset.tab || '') : '';
  }

  /* ============================================================
     一、一键体检
     ============================================================ */
  const SVG_OPEN = '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">';
  const BL_ICO = {
    ok: SVG_OPEN + '<path d="m5 12.5 4.5 4.5L19 7.5"/></svg>',
    warn: SVG_OPEN + '<path d="M12 3.5 2.8 19.5h18.4L12 3.5z"/><path d="M12 9.5v4.5"/><path d="M12 17.2h.01"/></svg>',
    risk: SVG_OPEN + '<circle cx="12" cy="12" r="9"/><path d="m9 9 6 6M15 9l-6 6"/></svg>',
    info: SVG_OPEN + '<circle cx="12" cy="12" r="9"/><path d="M12 11v5"/><path d="M12 7.6h.01"/></svg>',
    unknown: SVG_OPEN + '<circle cx="12" cy="12" r="9"/><path d="M9.4 9.3a2.7 2.7 0 0 1 5.2.9c0 1.8-2.6 2.2-2.6 4"/><path d="M12 17.4h.01"/></svg>',
  };
  const BL_ST = { ok: '正常', warn: '提醒', risk: '风险', info: '提示', unknown: '未知' };

  /* 每一项「这项是干什么的」：大白话 / 专业用语 两套口径 */
  const BL_WHY = {
    defender: ['Windows 自带的杀毒防护（Microsoft Defender）。实时保护、行为监控、下载扫描这几项，是拦住银狐这类木马的主力。',
               'Microsoft Defender 实时保护、行为监控、IOAV、篡改防护与 ASR 规则状态；未全开时可由本工具强制启用。'],
    defender_asr: ['Defender 的“攻击面缩减”规则，专门拦截 Office 宏、脚本宿主等木马常用入口。',
                   'Defender ASR 规则未全部处于阻断模式；缺失项会降低对脚本 / 宏入口的拦截能力。'],
    defender_exclusions: ['Defender 的排除项 = 不扫描的白名单目录或文件。木马常偷偷加排除项来藏身；如果你没自己加过，要留意。',
                          'Defender 排除路径统计；非本人配置的排除项可能被用于规避扫描，本工具只提示、不自动删除。'],
    smartscreen: ['打开来路不明的下载程序前，SmartScreen 会先拦一下，是防钓鱼、防木马下载的保险。',
                  'Windows SmartScreen 信誉筛选开关（HKLM / HKCU Explorer SmartScreenEnabled）。'],
    firewall: ['Windows 防火墙按“域 / 专用 / 公用”三套网络分开开关，关掉等于把门敞开。',
               'Windows 防火墙三类配置文件状态；全部启用才能阻止入站与异常出站。'],
    rdp: ['远程桌面允许别人从网络登录这台电脑。个人电脑不用就该关掉。',
          '远程桌面（Terminal Server fDenyTSConnections）状态；关闭可减少远程爆破面。'],
    smb445: ['445 端口是 Windows 文件共享的入口，也是蠕虫在局域网里横向传播最爱走的通道。',
             '本机 445 端口监听状态；监听中会增加 SMB 横向移动与漏洞利用面。'],
    uac: ['UAC 是 Windows 的“管理员确认”弹窗。关掉它，恶意程序就能悄悄改系统设置。',
          '用户账户控制（EnableLUA）状态；关闭会显著降低提权门槛。'],
    office_macro: ['Office 里的宏 = 文档打开时自动运行的小脚本。银狐常把木马伪装成带宏的 Word / Excel 附件。',
                   'Office Word / Excel / PowerPoint 的 VBAWarnings 配置；未设为“启用所有宏”即视为安全。'],
    wsh: ['Windows 脚本宿主：用来运行 .vbs / .js 小脚本。银狐常拿它当第一棒，普通用户平时很少需要它。',
          'Windows Script Host（HKLM ...\\Windows Script Host\\Settings\\Enabled）；禁用可降低脚本投递面，但可能影响部分登录脚本。'],
    autoplay: ['自动播放：插上 U 盘或光盘就自动运行里面的内容。银狐会借 U 盘传播，日常建议关掉。',
               '自动播放（HKCU ...\\AutoplayHandlers DisableAutoplay）；关闭可阻断 U 盘 / 光盘自动执行。'],
    smb1: ['SMBv1 是三十年前的老文件共享协议，漏洞很多（“永恒之蓝”就是它）。现在没必要开着。',
           'SMBv1 服务端协议开关（LanmanServer\\Parameters SMB1）；关闭后重启生效。'],
    lsa_ppl: ['LSA 保护：让系统里保存密码摘要的核心进程更难被木马“读内存”偷走。',
              'LSA 凭据保护（RunAsPPL）；未启用时凭据窃取门槛更低，需要重启，本工具不自动修改。'],
    driver_blocklist: ['微软维护的“有漏洞的合法驱动”黑名单。有些木马会拿这些旧驱动当跳板绕过杀软（BYOVD）。',
                       'Microsoft Vulnerable Driver Blocklist（CI\\Config）；关闭后 BYOVD 绕过风险上升。'],
    hvci: ['基于虚拟化的内存完整性：阻止有问题的驱动往内核里塞代码。',
           'HVCI / 内存完整性状态；启用需要 CPU 虚拟化与兼容驱动支持。'],
    secureboot: ['安全启动：开机时只允许被信任的引导程序加载，防止启动层木马。',
                 'UEFI Secure Boot 状态；关闭会降低引导链完整性。'],
    update: ['Windows 更新：系统补丁能堵住已知漏洞。这里只看最近有没有成功装过更新。',
             'Windows Update 最近成功安装时间；读取不到时显示“未知”，不影响其它检查。'],
  };

  function blScore(c) {
    c = c || {};
    const s = 100 - (+c.risk || 0) * 10 - (+c.warn || 0) * 4 - (+c.info || 0) * 1;
    return Math.max(0, Math.min(100, s));
  }
  function blGrade(score) {
    if (score >= 90) return { cls: 'good', plain: '状况良好', pro: '低风险' };
    if (score >= 70) return { cls: 'mid', plain: '需要留意', pro: '中等风险' };
    return { cls: 'bad', plain: '存在风险', pro: '高风险' };
  }
  function blSig(r) {
    if (!r || typeof r !== 'object') return '';
    const c = r.counts || {}, u = r.undo || {};
    const its = (r.items || []).map((x) => (x.id || '') + ':' + (x.status || '') + ':' + (x.fix_id ? 1 : 0) + ':' + ((x.extra || []).length)).join(',');
    const hist = (r.history || []).map((x) => (x.time || '') + ':' + (x.items || 0)).join(',');
    return [r.checked_at || 0, c.ok || 0, c.warn || 0, c.risk || 0, c.info || 0, c.unknown || 0, its,
      u.count || 0, (u.last && u.last.time) || '', hist, r.admin ? 1 : 0].join('|');
  }

  let BL = { filter: 'all', res: null, sig: '', busy: false };

  function blSet(res) {
    if (!res || typeof res !== 'object') return false;
    BL.res = res;
    BL.sig = blSig(res);
    return true;
  }

  function blRender() {
    const root = q('#blRoot');
    if (!root) return;
    const r = BL.res;
    if (!r || !Array.isArray(r.items) || !r.items.length) {
      root.innerHTML = '<div class="bl-loading">' + esc(TX('正在读取体检结果…', '正在读取体检结果…')) + '</div>';
      return;
    }
    const c = r.counts || {};
    const items = r.items.slice();
    const score = blScore(c);
    const grade = blGrade(score);
    const fixIds = [];
    items.forEach((it) => { if (it.fix_id && fixIds.indexOf(it.fix_id) < 0) fixIds.push(it.fix_id); });
    const u = r.undo || {};
    const countsLine = isPlain()
      ? '共检查 ' + items.length + ' 项：正常 ' + (c.ok || 0) + ' · 提醒 ' + (c.warn || 0) + ' · 风险 ' + (c.risk || 0) + ' · 提示 ' + (c.info || 0) + ' · 未知 ' + (c.unknown || 0)
      : '共检查 ' + items.length + ' 项：通过 ' + (c.ok || 0) + ' · 警告 ' + (c.warn || 0) + ' · 风险 ' + (c.risk || 0) + ' · 信息 ' + (c.info || 0) + ' · 未知 ' + (c.unknown || 0);
    const lock = BL.busy ? ' disabled' : '';

    let h = '';
    h += '<div class="bl-hero" data-grade="' + grade.cls + '">' +
      '<div class="bl-ring" aria-hidden="true"><b>' + score + '</b><span>' + esc(TX('健康分', '健康分')) + '</span></div>' +
      '<div class="bl-hero-main"><h2>' + esc(TX('整体状况：' + grade.plain, '总体评估：' + grade.pro)) + '</h2>' +
      '<p>' + esc(countsLine) + '</p>' +
      '<p class="bl-time">' + esc(TX('上次体检：', '最近体检：') + (r.checked_at_str || '—') +
        TX(' · 体检本身只读，不会改动任何设置；修复只改标了“可修复”的项', ' · 检查阶段只读；修复仅限白名单项并记录原值')) + '</p></div>' +
      '<div class="bl-hero-acts">' +
      '<button class="btn" id="blRun" type="button"' + lock + '>' + esc(TX('重新体检', '重新体检')) + '</button>' +
      '<button class="btn primary" id="blFixAll" type="button"' + lock + (fixIds.length ? '' : ' disabled') + '>' +
      esc(TX('一键修复全部', '一键修复全部') + (fixIds.length ? '（' + fixIds.length + '）' : '')) + '</button>' +
      '</div></div>';

    if (r.admin === false) {
      h += '<div class="bl-warnbar">' + esc(TX('当前不是管理员权限：可以体检，但修复会失败。请在设置里用管理员身份重启本工具。',
        '当前进程无管理员权限：可执行检查，修复操作将失败；请以管理员身份重启。')) + '</div>';
    }
    if (u.available && u.last) {
      const undoLine = TX('上次修复：', '最近一次修复：') + '<b>' + esc(u.last.label || '') + '</b>' +
        (u.last.time ? '（' + esc(u.last.time) + '）' : '') +
        TX(' · 可撤销，还原为修复前的原值', ' · 支持撤销还原') +
        ((u.count || 0) > 0 ? TX(' · 共 ' + u.count + ' 条可撤销记录', ' · 共 ' + u.count + ' 条可撤销记录') : '');
      h += '<div class="bl-undo"><span>' + undoLine + '</span>' +
        '<button class="btn mini" id="blUndo" type="button"' + lock + '>' + esc(TX('撤销上次修复', '撤销上次修复')) + '</button></div>';
    }

    const filters = [['all', TX('全部', '全部')], ['issue', TX('只看问题', '仅问题项')], ['fixable', TX('可修复', '可修复项')]];
    h += '<div class="bl-bar"><div class="seg" id="blFilter">' +
      filters.map((f) => '<button type="button" data-f="' + f[0] + '"' + (BL.filter === f[0] ? ' class="on"' : '') + '>' + esc(f[1]) + '</button>').join('') +
      '</div><span class="bl-hint">' + esc(TX('修复前会记下原值，点「撤销上次修复」就能还原；同权限管理员仍可手动改回。',
        '每项修复前记录原值，可一键撤销；同权限管理员仍可改回（安全边界）。')) + '</span>' +
      '<button class="btn mini" id="blExport" type="button"' + lock + '>' + esc(TX('导出体检卡', '导出体检卡')) + '</button></div>';

    let list = items;
    if (BL.filter === 'issue') list = items.filter((it) => it.status === 'warn' || it.status === 'risk');
    if (BL.filter === 'fixable') list = items.filter((it) => !!it.fix_id);

    h += '<div class="bl-list">';
    if (!list.length) {
      h += '<div class="bl-empty">' + esc(TX('这个筛选下没有项目。', '当前筛选条件下没有项目。')) + '</div>';
    } else {
      list.forEach((it) => {
        const st = BL_ST[it.status] ? it.status : 'unknown';
        const why = BL_WHY[it.id];
        const whyTxt = why ? (isPlain() ? why[0] : why[1]) : TX('系统安全设置检查项。', '系统安全基线检查项。');
        const fixLabel = it.fix_id
          ? (it.fix_id === 'defender_enforce' ? TX('强制开启 Defender', '强制启用 Defender') : TX('一键修复', '修复'))
          : '';
        let extraHtml = '';
        if (Array.isArray(it.extra) && it.extra.length) {
          const show = it.extra.slice(0, 10);
          extraHtml = '<ul class="bl-extra">' + show.map((x) => '<li>' + esc(x) + '</li>').join('') +
            (it.extra.length > show.length ? '<li class="bl-extra-more">…' + esc(TX('还有 ' + (it.extra.length - show.length) + ' 项', '另有 ' + (it.extra.length - show.length) + ' 项')) + '</li>' : '') +
            '</ul>';
        }
        h += '<article class="bl-item" data-st="' + st + '">' +
          '<div class="bl-ic" aria-hidden="true">' + (BL_ICO[st] || BL_ICO.unknown) + '</div>' +
          '<div class="bl-body"><div class="bl-top"><span class="bl-name">' + esc(it.name || it.id || '') + '</span>' +
          '<span class="bl-tag ' + st + '">' + esc(BL_ST[st] || st) + '</span>' +
          (it.fix_id ? '<span class="bl-fixflag">' + esc(TX('可修复', '可修复')) + '</span>' : '') + '</div>' +
          '<p class="bl-detail">' + esc(it.detail || '') + '</p>' + extraHtml +
          '<p class="bl-why">' + esc(whyTxt) + '</p></div>' +
          (it.fix_id ? '<div class="bl-act"><button class="btn mini primary" type="button" data-blfix="' + esc(it.fix_id) + '"' + lock + '>' + esc(fixLabel) + '</button></div>' : '') +
          '</article>';
      });
    }
    h += '</div>';
    const hist = Array.isArray(r.history) ? r.history : [];
    if (hist.length) {
      h += '<div class="bl-hist"><div class="bl-hist-head"><b>' + esc(TX('最近修复记录', '最近修复记录')) + '</b>' +
        '<span>' + esc(TX('共 ' + hist.length + ' 批；每次「撤销上次修复」撤回最近一批，可连续撤销', '共 ' + hist.length + ' 批；撤销按批次倒序执行')) + '</span></div><ul>' +
        hist.slice(0, 6).map((x) => '<li><span class="bl-hist-t">' + esc(x.time || '') + '</span><span class="bl-hist-l">' + esc(x.label || '') + '</span>' +
          (x.items > 1 ? '<em>' + esc(TX(x.items + ' 项', x.items + ' 项')) + '</em>' : '') + '</li>').join('') +
        (hist.length > 6 ? '<li class="bl-extra-more">…' + esc(TX('还有 ' + (hist.length - 6) + ' 批更早的记录', '另有 ' + (hist.length - 6) + ' 批更早记录')) + '</li>' : '') +
        '</ul></div>';
    }
    root.innerHTML = h;

    const badge = q('#tabBaselineCount');
    if (badge) {
      const issues = (+c.risk || 0) + (+c.warn || 0);
      badge.textContent = issues > 0 ? String(issues) : '';
      badge.className = (+c.risk || 0) > 0 ? 'crit' : (issues > 0 ? 'high' : '');
    }
  }

  async function blLoadStatus() {
    try {
      const r = await fetch('/api/sysaudit/status', { headers: { 'Accept': 'application/json' } });
      const d = await r.json();
      if (d && d.ok) {
        const res = d.result || {};
        if (d.undo) res.undo = d.undo;
        if (res && res.items && res.items.length && blSig(res) !== BL.sig) blSet(res);
      }
    } catch (e) { /* 网络异常时保留现有结果 */ }
    blRender();
  }

  async function blRun() {
    if (BL.busy) return;
    BL.busy = true;
    blRender();
    try {
      const r = await api('/api/sysaudit/run', {});
      if (r && r.result && r.result.items && r.result.items.length) blSet(r.result);
      toast((r && r.msg) || TX('体检完成', '体检完成'), r && r.ok ? 'ok' : 'err');
    } catch (e) { toast(TX('体检请求失败', '体检请求失败'), 'err'); }
    BL.busy = false;
    blRender();
    try { await poll(); } catch (e) { /* 忽略 */ }
  }

  async function blFixOne(fid) {
    if (BL.busy || !fid || !BL.res) return;
    const items = BL.res.items || [];
    const names = items.filter((it) => it.fix_id === fid).map((it) => it.name || it.id || '');
    const ok = await confirmBox({
      title: TX('执行修复：', '执行修复：') + (names[0] || fid),
      body: '<p>' + esc(TX('将修改这一项安全设置：', '将修改以下白名单安全设置：')) + '</p>' +
        '<ul class="bl-cf-list">' + names.map((x) => '<li>' + esc(x) + '</li>').join('') + '</ul>' +
        '<p>' + esc(TX('修改前会记录原值，可在本页点「撤销上次修复」还原；同权限管理员仍可改回。',
          '修复前记录原值，可在本页撤销；同权限管理员仍可改回（安全边界）。')) + '</p>',
      okText: TX('修复', '修复'), danger: false,
    });
    if (!ok) return;
    BL.busy = true;
    blRender();
    try {
      const r = await api('/api/sysaudit/fix', { fix_id: fid });
      if (r && r.result && r.result.items && r.result.items.length) blSet(r.result);
      toast((r && r.msg) || (r && r.ok ? TX('已修复', '修复完成') : TX('修复失败', '修复失败')), r && r.ok ? 'ok' : 'err');
    } catch (e) { toast(TX('修复请求失败', '修复请求失败'), 'err'); }
    BL.busy = false;
    blRender();
    try { await poll(); } catch (e) { /* 忽略 */ }
  }

  async function blFixAll() {
    if (BL.busy || !BL.res) return;
    const items = BL.res.items || [];
    const seen = [], lines = [];
    items.forEach((it) => {
      if (it.fix_id && seen.indexOf(it.fix_id) < 0) {
        seen.push(it.fix_id);
        lines.push(it.name || it.id || it.fix_id);
      }
    });
    if (!seen.length) { toast(TX('当前没有可修复的项目', '当前无可修复项'), 'ok'); return; }
    const ok = await confirmBox({
      title: TX('一键修复全部（' + seen.length + ' 项）', '一键修复全部（' + seen.length + ' 项）'),
      body: '<p>' + esc(TX('将依次执行下面这些安全修复，并自动记录修改前的原值（之后可在本页一键撤销）：',
        '将依次执行以下白名单修复并记录修改前原值（支持整批撤销）：')) + '</p>' +
        '<ul class="bl-cf-list">' + lines.map((x) => '<li>' + esc(x) + '</li>').join('') + '</ul>' +
        '<p>' + esc(TX('只改白名单里的系统设置；Defender 走系统自带能力强制开启；SMBv1 与驱动阻止列表重启后完全生效。',
          '仅修改白名单项；Defender 走系统自带接口；SMBv1 与驱动阻止列表需重启完全生效。')) + '</p>',
      okText: TX('全部修复', '全部修复'), danger: false,
    });
    if (!ok) return;
    BL.busy = true;
    blRender();
    try {
      const r = await api('/api/sysaudit/fix_all', {});
      if (r && r.result && r.result.items && r.result.items.length) blSet(r.result);
      toast((r && r.msg) || (r && r.ok ? TX('已修复', '修复完成') : TX('修复失败', '修复失败')), r && r.ok ? 'ok' : 'err');
      if (r && Array.isArray(r.results)) {
        const bad = r.results.filter((x) => !x.ok);
        if (bad.length) {
          BL.busy = false;
          blRender();
          await confirmBox({
            title: TX('部分项目没修好', '部分修复未生效'),
            body: '<ul class="bl-cf-list">' + bad.map((x) => '<li><b>' + esc(x.fix_id) + '</b>：' + esc(x.msg || TX('失败', '失败')) + '</li>').join('') + '</ul>',
            okText: TX('知道了', '知道了'), hideCancel: true, danger: false,
          });
        }
      }
    } catch (e) { toast(TX('修复请求失败', '修复请求失败'), 'err'); }
    BL.busy = false;
    blRender();
    try { await poll(); } catch (e) { /* 忽略 */ }
  }

  async function blUndo() {
    if (BL.busy || !BL.res) return;
    const u = BL.res.undo || {};
    const label = (u.last && u.last.label) || TX('上次修复', '最近一次修复');
    const tm = (u.last && u.last.time) || '';
    const ok = await confirmBox({
      title: TX('撤销上次修复？', '撤销最近一次修复？'),
      body: '<p>' + esc(TX('将把下面这些设置恢复为修复前的原值：', '将把以下设置恢复为修复前原值：')) + '</p>' +
        '<div class="bl-cf-box"><b>' + esc(label) + '</b>' + (tm ? '（' + esc(tm) + '）' : '') + '</div>' +
        '<p>' + esc(TX('恢复后这些项会回到体检前的状态；如果某项现在已经被别的软件改过，撤销会以本工具记下的原值为准。',
          '恢复后上述项回到修复前状态；若期间被其它软件修改，以本工具记录的原值为准。')) + '</p>',
      okText: TX('撤销修复', '撤销修复'), danger: true,
    });
    if (!ok) return;
    BL.busy = true;
    blRender();
    try {
      const r = await api('/api/sysaudit/undo', {});
      if (r && r.result && r.result.items && r.result.items.length) blSet(r.result);
      toast((r && r.msg) || (r && r.ok ? TX('已撤销', '已撤销') : TX('撤销失败', '撤销失败')), r && r.ok ? 'ok' : 'err');
    } catch (e) { toast(TX('撤销请求失败', '撤销请求失败'), 'err'); }
    BL.busy = false;
    blRender();
    try { await poll(); } catch (e) { /* 忽略 */ }
  }

  async function blExport() {
    if (BL.busy) return;
    BL.busy = true;
    blRender();
    let r = null;
    try { r = await api('/api/baseline/export', {}); } catch (e) { r = null; }
    if (r && r.result && r.result.items && r.result.items.length) blSet(r.result);
    BL.busy = false;
    blRender();
    if (r && r.ok && r.path) {
      toast(r.msg || TX('体检卡已生成', '体检卡已生成'), 'ok');
      const open = await confirmBox({
        title: TX('体检卡已生成', '体检卡已生成'),
        body: '<p>' + esc(TX('已保存为可离线打开的 HTML 体检卡：', '已生成独立 HTML 体检卡：')) + '</p><p><code>' + esc(r.path) + '</code></p><p>' + esc(TX('是否现在打开？', '是否立即打开？')) + '</p>',
        okText: TX('打开体检卡', '打开体检卡'), danger: false,
      });
      if (open) {
        try { await api('/api/open', { path: r.path }); } catch (e) { /* 忽略 */ }
      }
    } else {
      toast((r && r.msg) || TX('导出体检卡失败', '导出体检卡失败'), 'err');
    }
  }

  function bindBaseline() {
    const pane = q('#pane-baseline');
    if (!pane) return;
    pane.addEventListener('click', (e) => {
      if (e.target.closest('#blRun')) { blRun(); return; }
      if (e.target.closest('#blFixAll')) { blFixAll(); return; }
      if (e.target.closest('#blUndo')) { blUndo(); return; }
      if (e.target.closest('#blExport')) { blExport(); return; }
      const fb = e.target.closest('#blFilter button[data-f]');
      if (fb) { BL.filter = fb.dataset.f || 'all'; blRender(); return; }
      const fx = e.target.closest('[data-blfix]');
      if (fx && !fx.disabled) { blFixOne(fx.getAttribute('data-blfix') || ''); }
    });
  }

  /* ============================================================
     二、启动与登录项
     ============================================================ */
  let SU = { data: null, loading: false, busy: false, q: '', kind: 'all', issue: false, showMs: false, fetchedAt: 0, gen: 0, refreshing: false };

  function _suCancelFollow() {
    if (SU.staleTimer) { clearTimeout(SU.staleTimer); SU.staleTimer = 0; }
  }

  const SU_RISK = {
    risk: { cls: 'risk', plain: '可疑', pro: '高风险' },
    warn: { cls: 'warn', plain: '留意', pro: '警告' },
    ok: { cls: 'ok', plain: '正常', pro: '正常' },
    info: { cls: 'info', plain: '信息', pro: '信息' },
  };
  const SU_GROUPS = [
    { key: 'run', plain: '登录启动项与启动文件夹', pro: '登录启动项与启动文件夹（Run / RunOnce / Startup）' },
    { key: 'task', plain: '登录 / 开机计划任务', pro: '登录 / 开机触发的计划任务' },
    { key: 'service', plain: '自动启动服务', pro: '自动启动服务（Start=2）' },
    { key: 'other', plain: '其他登录点与劫持点（只读）', pro: '其他登录点 / 劫持点（Winlogon / IFEO / WMI / COM / 屏保 / AppCertDlls / 启动目录重定向 / Active Setup 等，只读）' },
  ];

  function suGroupOf(it) { return it.kind === 'startup' ? 'run' : it.kind; }

  function suVisible() {
    const d = SU.data;
    const items = d && Array.isArray(d.items) ? d.items : [];
    const kw = (SU.q || '').trim().toLowerCase();
    return items.filter((it) => {
      if (SU.kind !== 'all' && suGroupOf(it) !== SU.kind) return false;
      if (!SU.showMs && it.kind === 'service' && it.microsoft) return false;
      if (SU.issue && !(it.risk === 'risk' || it.risk === 'warn')) return false;
      if (kw) {
        const hay = [it.name, it.command, it.exe, it.publisher, it.location, it.source, it.risk_reason,
          it.svc_name, it.task_full, it.protected_reason].join(' ').toLowerCase();
        if (hay.indexOf(kw) < 0) return false;
      }
      return true;
    });
  }

  function suSigHtml(it) {
    const s = it.sig || '';
    const pub = it.publisher || '';
    let badge;
    if (s === 'ok') badge = '<span class="su-sig ok">✓ ' + esc(TX('签名有效', '有效签名')) + '</span>';
    else if (s === 'unsigned') badge = '<span class="su-sig warn">' + esc(TX('未签名', '未签名')) + '</span>';
    else if (s === 'forged') badge = '<span class="su-sig bad">' + esc(TX('签名异常', '签名被篡改')) + '</span>';
    else if (s === 'untrusted') badge = '<span class="su-sig bad">' + esc(TX('证书不受信任', '不受信任证书')) + '</span>';
    else badge = '<span class="su-sig">' + esc(TX('无签名信息', '无签名信息')) + '</span>';
    let pubLine = '';
    if (pub && pub !== '未签名' && pub !== '签名有效') {
      pubLine = '<div class="su-pub" title="' + esc(pub) + '">' + esc(clip(pub, 42)) + '</div>';
    }
    return badge + pubLine;
  }

  function suRow(it) {
    const rk = SU_RISK[it.risk] || SU_RISK.info;
    const prot = !!it.protected;
    const off = !it.enabled;
    const lock = (SU.busy || SU.loading) ? ' disabled' : '';
    const name = it.name || it.svc_name || it.task_full || it.id || '';
    let tags = '';
    if (off) tags += '<span class="su-tag off">' + esc(TX('已禁用', '已禁用')) + '</span>';
    if (prot) tags += '<span class="su-tag prot" title="' + esc(it.protected_reason || '') + '">' + esc(TX('受保护', '受保护')) + '</span>';
    if (it.trusted) tags += '<span class="su-tag trust" title="' + esc(TX('你标记为可信的条目，不再计入风险 / 提醒；命令被改过后自动失效', '已标记可信；命令变更后失效')) + '">' + esc(TX('已信任', '可信')) + '</span>';
    const sub = (it.location || it.source || '') +
      (it.kind === 'service' && it.svc_name && it.svc_name !== name ? ' · ' + it.svc_name : '');
    const disabledLine = (!off && it.disabled_at) ? '' : (off && it.disabled_at
      ? '<div class="su-sub">' + esc(TX('本工具于 ' + it.disabled_at + ' 禁用，可随时启用恢复', '由本工具于 ' + it.disabled_at + ' 禁用，可恢复')) + '</div>' : '');
    const cmd = it.command || it.exe || '';
    const reason = it.risk_reason || (it.risk === 'ok' ? TX('未见异常', '未见异常') : '');

    let act;
    if (!it.manageable) {
      act = '<span class="su-ro" title="' + esc(TX('为安全起见只读展示，不提供一键修改', '只读展示，不提供自动修改')) + '">' + esc(TX('只读', '只读')) + '</span>';
    } else if (prot) {
      act = '<span class="su-ro" title="' + esc(it.protected_reason || '') + '">' + esc(TX('受保护', '受保护')) + '</span>';
    } else if (off) {
      act = '<button class="btn mini primary" type="button" data-sutoggle="1" data-id="' + esc(it.id) + '" data-en="1"' + lock + '>' + esc(TX('启用', '启用')) + '</button>';
    } else {
      act = '<button class="btn mini su-disable" type="button" data-sutoggle="1" data-id="' + esc(it.id) + '" data-en="0"' + lock + '>' + esc(TX('禁用', '禁用')) + '</button>';
    }
    let trustBtn = '';
    if (it.manageable && !prot) {
      if (it.trusted) {
        trustBtn = '<button type="button" class="su-trustbtn" data-sutrust="1" data-id="' + esc(it.id) + '" data-trust="0"' + lock + '>' + esc(TX('取消信任', '取消信任')) + '</button>';
      } else if (it.risk === 'risk' || it.risk === 'warn') {
        trustBtn = '<button type="button" class="su-trustbtn" data-sutrust="1" data-id="' + esc(it.id) + '" data-trust="1"' + lock + '>' + esc(TX('标为可信', '标为可信')) + '</button>';
      }
    }

    return '<tr class="' + (off ? 'is-off' : '') + '">' +
      '<td><div class="su-nm"><b>' + esc(name) + '</b>' + tags + '</div>' +
      '<div class="su-sub">' + esc(sub) + '</div>' + disabledLine + '</td>' +
      '<td><div class="su-cmd" title="' + esc(cmd) + '">' + esc(clip(cmd, 320)) + '</div></td>' +
      '<td>' + suSigHtml(it) + '</td>' +
      '<td><span class="su-risk ' + rk.cls + '">' + esc(isPlain() ? rk.plain : rk.pro) + '</span>' +
      (reason ? '<div class="su-reason">' + esc(reason) + '</div>' : '') + trustBtn + '</td>' +
      '<td class="act">' + act + '</td></tr>';
  }

  function suRender() {
    const hero = q('#suHero'), note = q('#suNote'), list = q('#suList'), restoreBtn = q('#suRestoreAll');
    const d = SU.data;
    const items = d && Array.isArray(d.items) ? d.items : [];
    const c = (d && d.counts) || {};

    if (hero) {
      if (!d) hero.innerHTML = '';
      else {
        hero.innerHTML =
          '<div class="su-stat"><b>' + (c.total || 0) + '</b><span>' + esc(TX('启动 / 登录项总数', '条目总数')) + '</span><i>' + esc(TX('其中已启用 ' + (c.enabled || 0) + ' 项', '启用 ' + (c.enabled || 0) + ' 项')) + '</i></div>' +
          '<div class="su-stat risk"><b>' + (c.risk || 0) + '</b><span>' + esc(TX('可疑', '高风险')) + '</span><i>' + esc(TX('脚本宿主 / 隐藏窗口 / 临时目录 / 签名异常', '脚本宿主 / 隐藏参数 / 可写目录 / 签名异常')) + '</i></div>' +
          '<div class="su-stat warn"><b>' + (c.warn || 0) + '</b><span>' + esc(TX('需要留意', '警告')) + '</span><i>' + esc(TX('未签名、位于用户目录或文件已不在', '未签名 / 用户可写目录 / 文件缺失')) + '</i></div>' +
          '<div class="su-stat off"><b>' + (c.managed_disabled || 0) + '</b><span>' + esc(TX('已由本工具禁用', '本工具禁用中')) + '</span><i>' + esc(TX('随时可在本页点「启用」恢复', '支持单项或全部恢复原值')) + '</i></div>';
      }
    }
    if (restoreBtn) {
      const n = c.managed_disabled || 0;
      restoreBtn.style.display = n > 0 ? '' : 'none';
      restoreBtn.textContent = TX('恢复全部（' + n + '）', '全部恢复（' + n + '）');
      restoreBtn.disabled = !!SU.busy || !!SU.loading;
    }
    if (note) {
      if (SU.loading) {
        note.className = 'su-note';
        note.textContent = d
          ? TX('已显示上次结果，正在后台更新最新状态…', '已显示缓存结果，正在后台更新最新状态…')
          : TX('正在读取启动项…会查询计划任务、启动文件夹和文件签名，通常需要几秒。', '正在枚举启动项、计划任务与签名，通常需要数秒。');
      } else if (!d) {
        note.className = 'su-note';
        note.textContent = '';
      } else {
        const hiddenMs = items.filter((x) => x.kind === 'service' && x.microsoft).length;
        const trustedN = c.trusted || 0;
        note.className = 'su-note';
        note.textContent = (isPlain()
          ? '共 ' + items.length + ' 项' + (SU.showMs ? '' : '（已折叠 ' + hiddenMs + ' 个微软自带服务，勾选「显示微软服务」可展开）') +
            (trustedN ? '，已信任 ' + trustedN + ' 项（不计入风险 / 提醒）' : '') +
            '。来源：注册表 Run/RunOnce、启动文件夹、登录计划任务、自动启动服务，以及 Winlogon / IFEO / WMI / COM、屏保 / AppCertDlls / BootExecute / Winlogon 扩展值 / 登录脚本 / 启动目录重定向 / Active Setup / LSA 通知包 / 打印监视器 / NetSh / 时间提供程序等登录与劫持点。禁用只改启动开关、不删文件，可随时恢复；系统自带服务、本工具自身任务和只读登录点不提供禁用。自用脚本可在「评估」列点「标为可信」（只记在本机，不改系统设置）。'
          : '共 ' + items.length + ' 项' + (SU.showMs ? '' : '（已折叠 ' + hiddenMs + ' 个 Microsoft 服务，勾选「包含 Microsoft 服务」展开）') +
            (trustedN ? '，已信任 ' + trustedN + ' 项' : '') +
            '。来源：Run/RunOnce、Startup 目录、登录触发计划任务、StartupType=2 服务与 Winlogon/IFEO/WMI/COM、屏保/AppCertDlls/BootExecute/Winlogon 扩展值/登录脚本/启动目录重定向/Active Setup/LSA 通知包/打印监视器/NetSh/时间提供程序等只读劫持点。禁用仅切换启动状态并记录原始值，不删除文件；系统服务、本工具自身任务与只读登录点受保护；可管理项支持按指纹标记可信。');
      }
    }
    if (!list) return;
    if (!d) {
      list.innerHTML = SU.loading ? '<div class="su-empty">' + esc(TX('正在读取启动项…', '正在枚举启动项…')) + '</div>' : '';
      return;
    }

    const vis = suVisible();
    let h = '';
    SU_GROUPS.forEach((g) => {
      const arr = vis.filter((it) => suGroupOf(it) === g.key);
      if (!arr.length) return;
      h += '<section class="su-group"><div class="su-ghead"><span>' + esc(isPlain() ? g.plain : g.pro) + '</span><em>' + arr.length + '</em><i></i></div>' +
        '<div class="su-tablewrap"><table class="su-table">' +
        '<colgroup><col style="width:22%"><col style="width:30%"><col style="width:15%"><col style="width:20%"><col style="width:13%"></colgroup>' +
        '<thead><tr><th>' + esc(TX('名称 / 位置', '名称 / 位置')) + '</th><th>' + esc(TX('命令 / 程序', '命令 / 映像')) + '</th><th>' + esc(TX('发布者', '发布者 / 签名')) + '</th><th>' + esc(TX('评估', '评估')) + '</th><th class="act">' + esc(TX('操作', '操作')) + '</th></tr></thead>' +
        '<tbody>' + arr.map(suRow).join('') + '</tbody></table></div></section>';
    });
    if (!h) {
      h = '<div class="su-empty">' + esc(TX('没有符合筛选条件的项目。', '当前筛选条件下没有条目。')) + '</div>';
    }
    list.innerHTML = h;

    const tabEm = q('#tabStartupCount');
    if (tabEm) {
      const enabledRisk = items.filter((x) => x.enabled && x.risk === 'risk').length;
      const enabledWarn = items.filter((x) => x.enabled && x.risk === 'warn').length;
      const issues = enabledRisk + enabledWarn;
      tabEm.textContent = issues > 0 ? String(issues) : '';
      tabEm.className = enabledRisk > 0 ? 'crit' : (enabledWarn > 0 ? 'high' : '');
    }
  }

  async function suFetch(force, bg) {
    // bg=true 是秒开缓存后的静默追拉：不置 loading、不禁用按钮、也不显示「正在读取」，
    // 并且带 generation 校验——期间用户做了信任/禁用操作就丢弃这次旧结果，避免把刚改的状态盖回去。
    if (SU.loading || (bg && SU.refreshing)) return;
    const g = SU.gen;
    if (bg) SU.refreshing = true;
    else { SU.loading = true; suRender(); }
    let followUp = false;
    try {
      const r = await fetch('/api/startup/list' + (force ? '?force=1' : ''), { headers: { 'Accept': 'application/json' } });
      const d = await r.json();
      if (d && d.ok) {
        if (!bg || SU.gen === g) {
          SU.data = d;
          SU.fetchedAt = Date.now();
          followUp = !!d.stale;   // 秒开的是缓存：4.5 秒后再静默追拉一次后台刷新好的最新结果
        }
      } else if (!bg) { toast((d && d.msg) || TX('读取启动项失败', '读取启动项失败'), 'err'); }
    } catch (e) { if (!bg) toast(TX('读取启动项失败', '读取启动项失败'), 'err'); }
    if (bg) SU.refreshing = false; else SU.loading = false;
    if (!bg) suRender();
    else if (SU.gen === g) suRender();
    if (followUp && !SU.busy) {
      _suCancelFollow();
      SU.staleTimer = setTimeout(() => {
        SU.staleTimer = 0;
        if (!SU.loading && !SU.busy) suFetch(false, true);
      }, 4500);
    }
  }

  function suOpen() {
    // 首次打开不强制重扫：后端会用磁盘缓存秒开并后台刷新；只有「刷新」按钮与禁用/启用后才强制重扫
    if (!SU.data) suFetch(false);
    else if (Date.now() - SU.fetchedAt > 60000) suFetch(false);
    else suRender();
  }

  async function suToggle(btn) {
    if (SU.busy || SU.loading || !SU.data) return;
    const id = btn.getAttribute('data-id') || '';
    const enable = btn.getAttribute('data-en') === '1';
    const it = (SU.data.items || []).find((x) => x.id === id);
    if (!it) { toast(TX('找不到这个条目，请刷新列表', '条目不存在，请刷新列表'), 'err'); return; }
    const name = it.name || it.svc_name || it.task_full || '';
    const pub = it.publisher && it.publisher !== '未签名' ? it.publisher : TX('未签名 / 无签名信息', '未签名 / 无签名信息');
    const rk = SU_RISK[it.risk] || SU_RISK.info;
    const box = '<div class="bl-cf-box"><b>' + esc(name) + '</b><br>' +
      esc(it.location || it.source || '') + '<br><code>' + esc(clip(it.command || '', 240)) + '</code><br>' +
      esc(TX('发布者：', '发布者：') + pub + TX(' · 评估：', ' · 评估：') + (isPlain() ? rk.plain : rk.pro) + (it.risk_reason ? '（' + it.risk_reason + '）' : '')) + '</div>';
    let ok;
    if (enable) {
      ok = await confirmBox({
        title: TX('重新启用这个启动项？', '重新启用该启动项？'),
        body: '<p>' + esc(TX('会把它恢复成原来的启用方式和原始值：', '将恢复原有启用方式与原始值：')) + '</p>' + box +
          '<p>' + esc(TX('恢复后，下次开机或登录时它会像以前一样自动运行。', '恢复后将在下次开机/登录按原方式自动运行。')) + '</p>',
        okText: TX('启用', '启用'), danger: false,
      });
    } else {
      ok = await confirmBox({
        title: TX('禁用这个启动项？', '禁用该启动项？'),
        body: '<p>' + esc(TX('停用后，下次开机或登录时它不会自动运行（已经在运行的进程不受影响）：', '停用后下次开机/登录不再自动运行（当前已运行进程不受影响）：')) + '</p>' + box +
          '<p>' + esc(TX('如果它是你常用软件的输入法、驱动面板或安全组件，相关功能可能失效。只改启动开关、不删任何文件，之后可随时在本页点「启用」恢复。',
            '若该条目属于常用输入法、控制面板或安全组件，停用可能导致对应功能失效。只切换启动状态、不删除文件，可在本页随时「启用」恢复。')) + '</p>',
        okText: TX('禁用', '禁用'), danger: true,
      });
    }
    if (!ok) return;
    SU.busy = true;
    suRender();
    let done = false;
    try {
      const r = await api('/api/startup/toggle', { id: id, enable: enable });
      toast((r && r.msg) || (r && r.ok ? TX('已处理', '操作完成') : TX('操作失败', '操作失败')), r && r.ok ? 'ok' : 'err');
      done = !!(r && r.ok);
    } catch (e) { toast(TX('操作请求失败', '操作请求失败'), 'err'); }
    SU.busy = false;
    if (done) { _suCancelFollow(); SU.gen++; await suFetch(true); } else suRender();
    try { poll(); } catch (e) { /* 忽略 */ }
  }

  async function suRestoreAll() {
    if (SU.busy || SU.loading) return;
    const n = (SU.data && SU.data.counts || {}).managed_disabled || 0;
    if (!n) return;
    const ok = await confirmBox({
      title: TX('恢复全部由本工具禁用的启动项？', '全部恢复由本工具禁用的启动项？'),
      body: '<p>' + esc(TX('将把本工具禁用过的 ' + n + ' 项逐一恢复为原始状态（注册表原值、启动文件夹原位置、任务启用状态或服务原启动类型）。',
        '将把本工具禁用的 ' + n + ' 项逐一恢复为原始状态（注册表原值、Startup 文件位置、计划任务启用状态或服务原启动类型）。')) + '</p>',
      okText: TX('全部恢复', '全部恢复'), danger: false,
    });
    if (!ok) return;
    SU.busy = true;
    suRender();
    let restored = false;
    try {
      const r = await api('/api/startup/restore_all', {});
      restored = !!(r && r.ok);
      let msg = (r && r.msg) || '';
      if (r && Array.isArray(r.failed) && r.failed.length) {
        msg = (msg ? msg + '；' : '') + TX('未恢复：', '未恢复：') + clip(r.failed.slice(0, 3).join('；'), 160);
      }
      toast(msg || (r && r.ok ? TX('已恢复', '已恢复') : TX('恢复失败', '恢复失败')), r && r.ok ? 'ok' : 'err');
    } catch (e) { toast(TX('恢复请求失败', '恢复请求失败'), 'err'); }
    SU.busy = false;
    if (restored) { _suCancelFollow(); SU.gen++; }
    await suFetch(true);
    try { poll(); } catch (e) { /* 忽略 */ }
  }

  function bindStartup() {
    const pane = q('#pane-startup');
    if (!pane) return;
    const inp = q('#suQ');
    if (inp) inp.addEventListener('input', () => { SU.q = inp.value || ''; suRender(); });
    const issue = q('#suIssue');
    if (issue) issue.addEventListener('change', () => { SU.issue = !!issue.checked; suRender(); });
    const ms = q('#suShowMs');
    if (ms) ms.addEventListener('change', () => { SU.showMs = !!ms.checked; suRender(); });
    const kind = q('#suKind');
    if (kind) kind.addEventListener('click', (e) => {
      const b = e.target.closest('button[data-k]');
      if (!b) return;
      SU.kind = b.dataset.k || 'all';
      qa('#suKind button').forEach((x) => x.classList.toggle('on', x === b));
      suRender();
    });
    pane.addEventListener('click', (e) => {
      if (e.target.closest('#suRefresh')) { if (!SU.busy && !SU.loading) suFetch(true); return; }
      if (e.target.closest('#suRestoreAll')) { suRestoreAll(); return; }
      const tb = e.target.closest('button[data-sutrust]');
      if (tb && !tb.disabled) { suTrust(tb); return; }
      const b = e.target.closest('button[data-sutoggle]');
      if (b && !b.disabled) suToggle(b);
    });
  }

  async function suTrust(btn) {
    if (SU.busy || SU.loading || !SU.data) return;
    const id = btn.getAttribute('data-id') || '';
    const trust = btn.getAttribute('data-trust') === '1';
    const it = (SU.data.items || []).find((x) => x.id === id);
    if (!it) { toast(TX('找不到这个条目，请刷新列表', '条目不存在，请刷新列表'), 'err'); return; }
    const name = it.name || it.svc_name || it.task_full || '';
    const ok = await confirmBox({
      title: trust ? TX('把这个启动项标记为可信？', '将该启动项标记为可信？') : TX('取消信任这个启动项？', '取消该启动项的信任？'),
      body: (trust
        ? '<p>' + esc(TX('标为可信后，它不再计入「可疑 / 需要留意」，但不会被禁用、也不会删除任何文件；如果以后命令被改过，信任会自动失效。', '标记可信后不再计入风险 / 警告统计，不禁用、不删除；命令变更后信任自动失效。')) + '</p>'
        : '<p>' + esc(TX('取消信任后，会按原始评估重新计入风险 / 提醒。', '取消信任后恢复原始评估并重新计入风险 / 警告。')) + '</p>') +
        '<div class="bl-cf-box"><b>' + esc(name) + '</b><br>' + esc(it.location || it.source || '') +
        '<br><code>' + esc(clip(it.command || '', 220)) + '</code></div>',
      okText: trust ? TX('标为可信', '标为可信') : TX('取消信任', '取消信任'), danger: false,
    });
    if (!ok) return;
    SU.busy = true;
    suRender();
    try {
      const r = await api('/api/startup/trust', { id: id, trust: trust });
      if (r && r.ok) {
        if (r.list) { SU.data = r.list; SU.fetchedAt = Date.now(); }
        _suCancelFollow();
        SU.gen++;
        toast(r.msg || TX('已更新', '已更新'), 'ok');
      } else {
        toast((r && r.msg) || TX('操作失败', '操作失败'), 'err');
      }
    } catch (e) { toast(TX('操作请求失败', '操作请求失败'), 'err'); }
    SU.busy = false;
    suRender();
  }

  /* ============================================================
     二点五、公共网络安全检查（v2027.1.3.1；只做本机防御，不攻击网络）
     ============================================================ */
  const NG = { busy: false, sig: '' };
  const NG_RISK = { high: ['bad', '高危：疑似被监听 / 投毒'], medium: ['warn', '需注意'], ok: ['ok', '正常'] };
  const NG_REASON = { manual: '手动检查', network_changed: '检测到换网自动检查', startup: '启动自动检查', queued: '排队自动检查' };

  function ngRender(force) {
    const ng = (typeof STATE !== 'undefined' && STATE) ? STATE.netguard : null;
    const st = q('#ngState'), meta = q('#ngMeta'), checks = q('#ngChecks'), find = q('#ngFind'), auto = q('#ngAuto');
    if (!st || !ng) { if (st) { st.textContent = '不可用'; st.className = 'tag dim'; } return; }
    const last = ng.last || null;
    const iso = ng.isolating || {};
    const sig = JSON.stringify([ng.auto, ng.scanning, last && last.ts, last && last.risk,
      last && (last.findings || []).length, !!iso.active, iso.time, last && last.trusted]);
    if (!force && sig === NG.sig) return;
    NG.sig = sig;
    if (auto) auto.checked = !!ng.auto;
    if (ng.scanning && !last) {
      st.textContent = '正在检查…'; st.className = 'tag dim';
    } else if (ng.scanning) {
      st.textContent = '正在重新检查…'; st.className = 'tag dim';
    } else if (last) {
      const rk = NG_RISK[last.risk] || NG_RISK.ok;
      st.textContent = rk[1]; st.className = 'tag ' + rk[0];
    } else {
      st.textContent = '还没检查'; st.className = 'tag dim';
    }
    if (last) {
      let h = '上次检查 ' + esc(last.time || '') + ' · ' + esc(NG_REASON[last.reason] || last.reason || '') +
        ' · 网络 ' + esc(last.ssid || last.profile_name || '未命名/有线') +
        ' · 网关 ' + esc(last.gateway_ip || '?') + '（' + esc(last.gateway_mac || '未取到 MAC') + '）' +
        ' · DNS ' + esc((last.dns || []).join('、') || '未知') +
        (last.trusted ? ' · 已记录/信任该网络基线' : '');
      if (iso.active) h += '<br><b style="color:var(--crit)">已断网隔离：' + esc((iso.adapters || []).join('、') || '?') + '（' + esc(iso.time || '') + '）</b>';
      meta.innerHTML = h;
    } else {
      meta.textContent = '还没有检查结果，点「立即检查」。';
    }
    if (last) {
      const cs = (last.checks || []).map((c) => '<span class="ngchip ' + (c.ok ? 'ok' : 'bad') + '">' +
        (c.ok ? '✓ ' : '✕ ') + esc(c.label || '') + '：' + esc(c.detail || '') + '</span>').join('');
      checks.innerHTML = cs + ((last.errors || []).length ? '<span class="ngchip">部分采集提示：' + esc((last.errors || []).slice(0, 2).join('；')) + '</span>' : '');
      const fs = last.findings || [];
      if (!fs.length) find.innerHTML = '<div class="ngempty">✓ 未发现异常（网关 MAC 正常、DNS 缓存无投毒迹象、hosts/代理/防火墙正常）。</div>';
      else find.innerHTML = fs.map((f) => '<div class="ngitem ' + esc(f.level || '') + '"><b>[' + esc(f.rule_id || '') + '] ' +
        esc(f.title || '') + '</b> — ' + esc(f.evidence || '') +
        (f.advice ? '<div style="opacity:.82;margin-top:2px">建议：' + esc(f.advice) + '</div>' : '') + '</div>').join('');
    } else {
      checks.innerHTML = ''; find.innerHTML = '';
    }
    const scanBtn = q('#ngScan'), cutBtn = q('#ngCut'), resBtn = q('#ngRestore');
    if (scanBtn) scanBtn.disabled = !!ng.scanning;
    if (resBtn) resBtn.disabled = !iso.active;
    if (cutBtn) cutBtn.disabled = false;
  }

  async function ngAction(act, extra) {
    if (NG.busy) return;
    NG.busy = true;
    try {
      const r = await api('/api/netguard/action', Object.assign({ action: act }, extra || {}));
      toast((r && r.msg) || (r && r.ok ? '已执行' : '操作失败'), r && r.ok ? 'ok' : 'err');
    } catch (e) { toast('操作请求失败', 'err'); }
    NG.busy = false;
    NG.sig = '';
    try { await poll(); } catch (e) { /* 忽略 */ }
  }

  /* ============================================================
     二点六、安全加固开关（网络连接安全，v2027.1.4.1）
     ============================================================ */
  const HD = { loading: false, busy: false, data: null, sig: '' };

  async function hdLoad(force) {
    if (HD.loading) return;
    HD.loading = true;
    try {
      if (!HD.data) { try { hdRender(); } catch (e) { /* 忽略 */ } }
      const r = await fetch('/api/harden/status' + (force ? '?force=1' : '')).then((x) => x.json());
      if (r && r.ok) { HD.data = r; HD.sig = ''; hdRender(); }
      else toast((r && r.msg) || TX('读取加固状态失败', '读取加固状态失败'), 'err');
    } catch (e) { toast(TX('读取加固状态失败', '读取加固状态失败'), 'err'); }
    HD.loading = false;
  }

  function hdRender() {
    const root = q('#hdRoot'), sum = q('#hdSum'), foot = q('#hdFoot');
    if (!root) return;
    const d = HD.data;
    if (!d) {
      if (sum) sum.textContent = TX('正在读取当前网络加固状态…', '正在读取加固状态…');
      root.innerHTML = `<div class="hd-card"><div class="hd-virtnote">${esc(TX('正在读取…', '读取中…'))}</div></div>`;
      return;
    }
    const sig = JSON.stringify([d.ts, d.saved_ids, d.items.map((x) => [x.id, x.on, x.managed, x.state_zh, x.detail]), d.admin, HD.busy]);
    if (sig === HD.sig && root.dataset.rendered === '1') return;
    HD.sig = sig;
    root.dataset.rendered = '1';
    const items = d.items || [];
    const toggles = items.filter((x) => x.supported && x.known);
    const onN = toggles.filter((x) => x.on).length;
    if (sum) {
      sum.innerHTML = `<b>${esc(TX('已开启', '已加固'))} ${onN} / ${toggles.length}</b> ` +
        (HD.busy ? `<span class="tag warn">${esc(TX('正在修改并重新检查，请稍候…（约 10 秒）', '正在应用并刷新…'))}</span> ` : '') +
        (d.admin ? `<span class="wsub">${esc(TX('开关修改立即生效（标注“需重启”的除外）；首次修改前自动保存原值，随时可恢复', '修改立即写入系统并记录原值，支持一键恢复'))}</span>`
                 : `<span style="color:var(--crit)">${esc(TX('当前不是管理员权限，开关只能查看、不能修改（请用管理员身份运行）', '非管理员：只读，修改需管理员权限'))}</span>`) +
        ((d.saved_ids || []).length ? ` <span class="tag ok">${esc(TX('本工具已改过 ' + d.saved_ids.length + ' 项', '已修改 ' + d.saved_ids.length + ' 项'))}</span>` : '');
    }
    const btnAll = q('#hdAllOn'), btnRes = q('#hdRestore');
    if (btnAll) btnAll.disabled = !d.admin || HD.busy || onN === toggles.length;
    if (btnRes) btnRes.disabled = !d.admin || HD.busy || !(d.saved_ids || []).length;
    const info = d.info_items || [];
    const groups = [];
    const by = {};
    for (const it of items) {
      if (!by[it.group]) { by[it.group] = []; groups.push(it.group); }
      by[it.group].push(it);
    }
    const virt = d.virtualization || {};
    const feat = virt.features || {};
    const featZh = { '-1': '未知', '0': '未启用', '1': '已启用', '2': '已禁用', '3': '已启用（按需）' };
    const featName = { VirtualMachinePlatform: '虚拟机平台', HypervisorPlatform: 'HypervisorPlatform', 'Microsoft-Hyper-V-All': 'Hyper-V', 'Containers-DisposableClientVM': 'Windows 沙盒', 'Microsoft-Windows-Subsystem-Linux': 'WSL' };
    let h = '';
    for (const g of groups) {
      h += `<div class="hd-card"><div class="hd-card-head"><b>${esc(g)}</b></div>`;
      for (const it of by[g]) {
        const usable = it.supported && it.known && d.admin;
        h += `<div class="hd-item${it.on ? ' on' : ''}${it.managed ? ' managed' : ''}">` +
          `<div class="hd-main"><div class="hd-name"><b>${esc(it.name)}</b>` +
          (it.risk === 'high' ? '<span class="tag warn">改动需谨慎</span>' : '') +
          (it.reboot ? '<span class="tag dim">重启后生效</span>' : '') +
          (it.managed ? '<span class="tag ok">本工具改过</span>' : '') + '</div>' +
          `<div class="hd-desc">${esc(it.desc || '')}</div>` +
          `<div class="hd-state"><span class="hd-dot ${it.on ? 'ok' : 'off'}"></span>${esc(it.supported && it.known ? (it.state_zh || '') : TX('当前无法读取 / 不支持', '未知 / 不支持'))}${it.detail ? ' · ' + esc(it.detail) : ''}</div></div>` +
          `<label class="hd-switch" title="${esc(usable ? TX('点击切换', '切换开关') : TX('需要管理员权限或当前不可用', '不可用 / 需要管理员'))}">` +
          `<input type="checkbox" data-hd-id="${esc(it.id)}" ${it.on ? 'checked' : ''} ${usable && !HD.busy ? '' : 'disabled'}><i></i></label></div>`;
      }
      if (g === '老协议与名称解析') {
        for (const inf of info) {
          h += `<div class="hd-info"><b>${esc(inf.name || '')}</b>：${esc(inf.state_zh || '')}${inf.detail ? ' · ' + esc(inf.detail) : ''}</div>`;
        }
      }
      if (g === '虚拟化安全') {
        h += `<div class="hd-virtnote">` +
          (virt.notes || []).map((x) => `<div>· ${esc(x)}</div>`).join('') +
          `<div style="margin-top:4px">${esc(TX('可选功能', '可选功能'))}：` +
          Object.keys(feat).map((k) => esc((featName[k] || k) + '=' + (featZh[String(feat[k])] || feat[k]))).join(' · ') + `</div>` +
          `<div style="margin-top:4px">${esc(TX('说明：嵌套虚拟机（诱捕分析）需要先有可用的虚拟化平台；本机若未启用虚拟化平台，可选用免费虚拟机软件或后续再启用（需要管理员/重启）。', '说明：嵌套虚拟机诱捕分析依赖可用 hypervisor；可选功能状态见上，家庭版默认不提供 Hyper-V 管理器。'))}</div>` +
          `</div>`;
      }
      h += '</div>';
    }
    root.innerHTML = h;
    if (foot) {
      foot.innerHTML = `<div class="hd-virtnote">${esc(TX('边界：这里改的是本机 Windows 设置（防火墙 / 协议 / DNS / TLS / 虚拟化），不会攻击网络、不会上传任何数据；“全部开启”会把公用网络设为严格入站、关闭局域网入站共享/发现，并可能短暂中断 DNS 解析；遇到问题点「恢复原始设置」即可回到修改前的值。', '边界：仅修改本机 Windows 配置；批量开启会启用严格入站并切换到阿里 DoH，可能影响局域网共享与现有 DNS 解析；可一键恢复修改前原值。'))}</div>` +
        ((d.errors || []).length ? `<div class="wsub">${esc(TX('部分读取提示', '部分读取提示'))}：${esc((d.errors || []).slice(0, 3).join('；'))}</div>` : '');
    }
  }

  async function hdToggle(id, on, inputEl) {
    const it = ((HD.data || {}).items || []).find((x) => x.id === id);
    if (!it || HD.busy) { if (inputEl) inputEl.checked = !on; return; }
    const warn = it.risk === 'high' ? TX('这个开关改动风险较高，确定要', '该开关风险较高，确认') : TX('确定要', '确认');
    const okb = await confirmBox({
      title: (on ? warn + TX('开启', '开启') : warn + TX('关闭', '关闭')) + '「' + it.name + '」？',
      body: '<p>' + esc(it.desc || '') + '</p>' +
        '<p>' + esc(TX('当前状态：', '当前：') + (it.state_zh || '')) + '</p>' +
        (it.reboot ? '<p><b>' + esc(TX('此项需要重启电脑后才生效。', '需要重启后生效。')) + '</b></p>' : '') +
        '<p class="wsub">' + esc(TX('修改前的原值会自动保存，可在本页点「恢复原始设置」还原。', '原值会保存，可一键恢复。')) + '</p>',
      okText: on ? TX('开启', '开启') : TX('关闭', '关闭'),
      danger: !!it.risk && it.risk === 'high' && !on || it.id === 'firewall_all' && !on,
    });
    if (!okb) { if (inputEl) inputEl.checked = !on; return; }
    HD.busy = true;
    HD.sig = '';
    try {
      hdRender();
      const r = await api('/api/harden/toggle', { id: id, on: !!on });
      toast((r && r.msg) || (r && r.ok ? TX('已设置', '已设置') : TX('修改失败', '修改失败')), r && r.ok ? 'ok' : 'err');
      if (r && r.status) { HD.data = r.status; HD.sig = ''; }
      else await hdLoad(true);
    } catch (e) { toast(TX('修改请求失败', '修改请求失败'), 'err'); if (inputEl) inputEl.checked = !on; }
    HD.busy = false;
    HD.sig = '';
    hdRender();
  }

  async function hdBulk(kind) {
    if (HD.busy) return;
    const isAll = kind === 'all';
    const okb = await confirmBox({
      title: isAll ? TX('全部开启网络加固开关？', '开启全部加固开关？') : TX('恢复原始设置？', '恢复原始设置？'),
      body: isAll
        ? '<p>' + esc(TX('会把本页所有还没开启的加固项一次打开（防火墙、严格入站、阻断扫描端口、关闭入站共享/发现、SMB 签名/禁来宾、禁 LLMNR/WPAD/NetBIOS、Defender 网络保护、阿里 DoH、禁 TLS 1.0/1.1、强制 HTTPS 不降级）。', '将开启全部未启用的加固项（含严格入站、阿里 DoH、禁用 TLS 1.0/1.1、强制 HTTPS 不降级）。')) + '</p><p class="wsub">' + esc(TX('可能影响：局域网共享/打印、老网银或老客户端、切换 DNS 时短暂断网；每项原值都会保存，可一键恢复。', '可能影响局域网共享、旧客户端与 DNS 切换；原值保存，可恢复。')) + '</p>'
        : '<p>' + esc(TX('会把本工具改过的加固项恢复成修改前的原值（你手动改过的不会动）。', '把本工具改过的项恢复为修改前原值。')) + '</p>',
      okText: isAll ? TX('全部开启', '全部开启') : TX('恢复', '恢复'),
      danger: false,
    });
    if (!okb) return;
    HD.busy = true; HD.sig = ''; hdRender();
    try {
      const r = await api(isAll ? '/api/harden/enable_all' : '/api/harden/restore_all', {});
      toast((r && r.msg) || (r && r.ok ? TX('完成', '完成') : TX('操作失败', '操作失败')), r && r.ok ? 'ok' : 'err');
      if (r && r.status) { HD.data = r.status; HD.sig = ''; }
      else await hdLoad(true);
    } catch (e) { toast(TX('操作请求失败', '操作请求失败'), 'err'); }
    HD.busy = false; HD.sig = ''; hdRender();
  }

  /* ============================================================
     二点七、诱捕沙箱（多层虚拟机诱捕分析，v2027.1.5.1）
     ============================================================ */
  const VL = { data: null, loading: false, last: 0, err: '' };
  const VL_PHASE = { idle: '空闲（未运行）', starting: '正在启动虚拟机…', running: '运行中 · 观察事件', done: '本轮已完成（虚拟机保持运行，可停止）', stopping: '正在停止…', error: '出错' };
  const VL_SEV = { high: ['bad', '高危'], medium: ['warn', '注意'], info: ['', '信息'] };

  async function vlLoad(force) {
    if (VL.loading) return;
    VL.loading = true;
    try {
      const r = await fetch('/api/vmlab/status').then((x) => x.json());
      if (r && r.ok) { VL.data = r; VL.err = ''; vlRender(); }
      else if (r && r.msg) { VL.err = r.msg; vlRender(); }
    } catch (e) { VL.err = TX('读取诱捕沙箱状态失败', '读取状态失败'); }
    VL.loading = false;
  }

  function vlRender() {
    const env = q('#vlEnv'), topo = q('#vlTopo'), ev = q('#vlEvents'), counts = q('#vlCounts'), logs = q('#vlLogs'), note = q('#vlNote'), ph = q('#vlPhase');
    const d = VL.data;
    if (!d) { if (env) env.textContent = VL.err || TX('正在读取诱捕沙箱状态…', '读取状态…'); return; }
    const e = d.env || {};
    if (env) {
      env.innerHTML = `<div class="vl-env-row"><span class="tag ${e.ready ? 'ok' : 'bad'}">${esc(e.ready ? TX('环境就绪', '环境就绪') : TX('环境未就绪', '环境未就绪'))}</span>` +
        `<span>VirtualBox：${esc(e.version || TX('未检测到', '缺失'))}</span>` +
        `<span>镜像：${esc(e.iso_ok ? (TX('Alpine 虚拟镜像已就绪（', 'ISO 就绪（') + Math.round((e.iso_size || 0) / 1048576) + ' MB）') : TX('缺少 Alpine 镜像', '缺少 ISO'))}</span>` +
        `<span>隔离网络：intnet ${esc(e.intnet || 'sflab')}</span></div>` +
        ((e.issues || []).length ? `<div class="vl-issue">${esc(TX('需要先处理：', '问题：') + e.issues.join('；'))}</div>` : '');
    }
    if (ph) {
      const p = d.phase || 'idle';
      const ptext = (p === 'done' && d.auto_stopped) ? '本轮已完成 · 虚拟机已自动关闭' : (VL_PHASE[p] || p);
      ph.innerHTML = `<span class="tag ${p === 'error' ? 'bad' : p === 'done' ? 'ok' : p === 'idle' ? 'dim' : 'warn'}">${esc(ptext)}</span>` +
        (d.error ? ` <span class="vl-issue-inline">${esc(d.error)}</span>` : '') +
        (d.run_id ? ` <span class="wsub">run ${esc(d.run_id)}</span>` : '');
    }
    if (topo) {
      const nodes = (d.nodes && d.nodes.length) ? d.nodes : [];
      const decoy = nodes.find((n) => n.role === 'decoy');
      const analyses = nodes.filter((n) => n.role === 'analysis');
      const nodeBox = (n, cls) => `<div class="vl-node ${cls} ${n && n.state === 'online' ? 'online' : ''}">` +
        `<div class="vl-node-role">${esc(n ? n.label : '未启动')}</div>` +
        `<div class="vl-node-name mono">${esc(n ? n.name : '—')}</div>` +
        `<div class="vl-node-ip mono">${esc(n ? n.ip : '')}</div>` +
        `<div class="vl-node-st">${esc(n ? (n.state === 'online' ? TX('运行中', '在线') : n.state) : '')}</div></div>`;
      if (!nodes.length) {
        topo.innerHTML = `<div class="vl-topo-empty">${esc(TX('尚未启动。点击「启动诱捕链路」后，会创建/启动 1 台诱饵虚拟机 + 所选数量的分析虚拟机（全部在 VirtualBox 隔离内网 sflab 中）。', '尚未启动；点击启动创建诱饵 VM + N 台分析 VM（intnet sflab）。'))}</div>`;
      } else {
        topo.innerHTML = `<div class="vl-chain">` + nodeBox(decoy, 'decoy') +
          `<div class="vl-link"><b>内部网络 ${esc(e.intnet || 'sflab')}（隔离）</b><span>8080 测试载荷 / 8081 回连收集</span><i>→</i></div>` +
          `<div class="vl-analyses">` + analyses.map((n) => `<div class="vl-an">` + nodeBox(n, 'analysis') + `<div class="vl-node-sub">串口 ${esc(String(n.serial_port || '—'))} · 探针监控 /tmp/drop /proc</div></div>`).join('') + `</div></div>`;
      }
    }
    if (ev) {
      const evs = d.events || [];
      if (!evs.length) ev.innerHTML = `<div class="wnone">${esc(TX('暂无事件。', '暂无事件。'))}</div>`;
      else ev.innerHTML = evs.map((x) => {
        const sv = VL_SEV[x.severity] || VL_SEV.info;
        const ty = x.type === 'file' ? '落地' : x.type === 'proc' ? '进程' : x.type === 'net' ? '外联' : x.type === 'bait_hit' ? '诱饵命中' : x.type === 'agent_ready' ? '探针' : '心跳';
        return `<div class="vl-ev ${esc(x.severity || 'info')}"><time>${esc(x.time || '')}</time><span class="tag ${sv[0]}">${esc(sv[1])}</span>` +
          `<span class="vl-ev-ty">${esc(ty)}</span><b>${esc(x.node || '')}</b><span>${esc(x.summary || '')}</span></div>`;
      }).join('');
    }
    if (counts) {
      const c = d.event_counts || {};
      counts.textContent = `落地 ${c.file || 0} · 进程 ${c.proc || 0} · 外联 ${c.net || 0} · 诱饵命中 ${c.bait_hit || 0}`;
    }
    if (logs) {
      const nodes = d.nodes || [];
      if (!nodes.length) logs.innerHTML = `<div class="wnone">${esc(TX('启动后可查看各虚拟机串口输出。', '启动后显示串口尾部。'))}</div>`;
      else logs.innerHTML = nodes.map((n) => `<details class="vl-log"><summary><b>${esc(n.label)}</b> <span class="mono">${esc(n.name)}</span> <span class="wsub">${esc(n.state || '')}</span></summary><pre>${esc((n.tail || '').slice(-1400) || '（暂无输出）')}</pre></details>`).join('');
    }
    if (note) note.innerHTML = `<div class="hd-virtnote">${(d.notes || []).map((x) => '· ' + esc(x)).join('<br>')}<br>· ${esc(TX('边界：探针只轮询进程/文件/连接，不做内核钩子；默认仅跑无害测试脚本（Alpine 内存机、无真实恶意代码）。真实 Windows 木马需要另行准备 Windows 镜像与兼容探针；反虚拟机样本可能逃逸。', '边界：用户态轮询探针；默认无害测试脚本；Windows 真实样本需 Windows 镜像，反虚拟机样本可能逃逸。'))}</div>`;
    const btnStart = q('#vlStart'), btnStop = q('#vlStop'), sel = q('#vlCount'), chkAuto = q('#vlAutoStop');
    const busy = ['starting', 'running', 'stopping'].includes(d.phase);
    const anyOnline = (d.nodes || []).some((n) => n.state === 'online');
    if (btnStart) btnStart.disabled = !e.ready || busy;
    if (btnStop) btnStop.disabled = !['starting', 'running', 'done', 'error'].includes(d.phase) || (d.auto_stopped && !anyOnline);
    if (sel) { sel.disabled = busy; if (document.activeElement !== sel) sel.value = String(d.analysis_count || 2); }
    if (chkAuto && !busy && document.activeElement !== chkAuto) chkAuto.checked = d.auto_stop !== false;
  }

  async function vlAction(kind) {
    if (kind === 'start') {
      const n = Number((q('#vlCount') || {}).value || 2);
      const autoStop = !!((q('#vlAutoStop') || {}).checked);
      const okb = await confirmBox({
        title: TX('启动多层虚拟机诱捕链路？', '启动虚拟机诱捕链路？'),
        body: `<p>${esc(TX('将在 VirtualBox 中启动 1 台诱饵虚拟机 + ', '将启动 1 台诱饵 VM + '))}${n}${esc(TX(' 台分析虚拟机（各自 384MB 内存 / 1 vCPU），全部只连接 VirtualBox 内部网络 sflab，不与真实局域网/外网连通。', ' 台分析 VM（各 384MB / 1 vCPU），仅连 intnet sflab。'))}</p><p class="wsub">${esc(TX('默认运行无害测试脚本：分析机从诱饵机下载脚本 → 写入 /tmp/drop 并启动一个 sleep 进程 → 回连诱饵机；探针把事件回报主机并进入告警时间线。', '默认无害测试脚本；事件回传并写入告警时间线。'))}</p><p class="wsub">${esc(TX('启动约需 30–60 秒；期间会占用 CPU。', '启动约 30–60 秒。'))}${esc(autoStop ? TX('本轮完成后约 12 秒自动关闭虚拟机，避免后台占用；日志与事件保留。', '完成后约 12 秒自动关机。') : TX('已取消自动关闭，完成后虚拟机保持运行，记得点停止。', '完成后需手动停止。'))}</p>`,
        okText: TX('启动', '启动'), danger: false,
      });
      if (!okb) return;
      try {
        const r = await api('/api/vmlab/start', { analysis: n, auto_stop: autoStop });
        toast((r && r.msg) || (r && r.ok ? TX('已开始', '已开始') : TX('启动失败', '启动失败')), r && r.ok ? 'ok' : 'err');
      } catch (e) { toast(TX('启动请求失败', '启动请求失败'), 'err'); }
    } else {
      const okb = await confirmBox({ title: TX('停止并退出全部诱捕虚拟机？', '停止全部诱捕虚拟机？'), body: `<p>${esc(TX('会强制关闭 sf-decoy / sf-analysis-* 虚拟机并断开串口；Alpine 是内存系统，运行状态随之清除。', '关闭实验 VM 并清除内存运行状态。'))}</p>`, okText: TX('停止', '停止'), danger: true });
      if (!okb) return;
      try {
        const r = await api('/api/vmlab/stop', {});
        toast((r && r.msg) || (r && r.ok ? TX('已停止', '已停止') : TX('停止失败', '停止失败')), r && r.ok ? 'ok' : 'err');
      } catch (e) { toast(TX('停止请求失败', '停止请求失败'), 'err'); }
    }
    VL.last = 0; await vlLoad(true);
  }

  /* ============================================================
     三、标题 / 语言 / 页签联动
     ============================================================ */
  function guardMeta() {
    PAGE_META.baseline = isPlain()
      ? ['一键体检', '检查系统安全设置，能修的一键修好，修了还能撤回']
      : ['一键体检', '安全基线检查与白名单修复（可撤销）'];
    PAGE_META.startup = isPlain()
      ? ['开机自启管理', '看哪些东西会跟着开机或登录自动跑起来；可疑的可以先禁用，随时恢复']
      : ['启动与登录项', 'Run / 启动文件夹 / 登录任务 / 自动服务 / 其他登录点，安全禁用与恢复'];
    PAGE_META.harden = isPlain()
      ? ['安全加固', '网络连接安全开关：想开就开，改了还能一键恢复原样']
      : ['安全加固', '网络连接安全加固开关（防火墙/协议/DoH/虚拟化安全）；保存原值，可一键恢复'];
    PAGE_META.vmlab = isPlain()
      ? ['诱捕沙箱', '多层虚拟机隔离诱捕：诱饵机故意露破绽 → 分析机下载并释放进程 → 主机检测告警']
      : ['诱捕沙箱', 'VirtualBox 隔离内网多层虚拟机诱捕分析（诱饵机 + 1–3 台分析机），串口探针事件入告警'];
    const tb = q('.tab[data-tab="baseline"]'), ts = q('.tab[data-tab="startup"]'), th = q('.tab[data-tab="harden"]'), tv = q('.tab[data-tab="vmlab"]');
    if (tb) tb.title = isPlain() ? '一键体检' : '安全基线体检与修复';
    if (ts) ts.title = isPlain() ? '开机自启管理' : '启动与登录项';
    if (th) th.title = isPlain() ? '安全加固' : '安全加固开关';
    if (tv) tv.title = isPlain() ? '诱捕沙箱' : '诱捕沙箱（多层虚拟机）';
    const cur = activeTab();
    if (cur === 'baseline' || cur === 'startup' || cur === 'harden' || cur === 'vmlab') {
      try { setPageMeta(cur); } catch (e) { /* 忽略 */ }
    }
  }

  function init() {
    guardMeta();
    bindBaseline();
    bindStartup();
    document.body.dataset.tab = activeTab();

    /* 包一层 setLang：语言切换后刷新新页签的标题与动态文案 */
    try {
      const origSetLang = setLang;
      setLang = function (l) {
        origSetLang(l);
        try { guardMeta(); } catch (e) { /* 忽略 */ }
        try { blRender(); } catch (e) { /* 忽略 */ }
        try { suRender(); } catch (e) { /* 忽略 */ }
        try { HD.sig = ''; hdRender(); } catch (e) { /* 忽略 */ }
        try { vlRender(); } catch (e) { /* 忽略 */ }
      };
    } catch (e) { /* 忽略 */ }

    /* 包一层 poll：STATE 里的体检结果变化时同步到一键体检页 */
    if (typeof poll === 'function') {
      const origPoll = poll;
      poll = async function () {
        const r = await origPoll.apply(this, arguments);
        try {
          const au = STATE && STATE.enhanced && STATE.enhanced.sysaudit;
          if (au && blSig(au) !== BL.sig) {
            const changed = blSet(au);
            if (changed && q('#pane-baseline.active')) blRender();
          }
        } catch (e) { /* 忽略 */ }
        try { ngRender(); } catch (e) { /* 忽略 */ }
        try {
          if (activeTab() === 'vmlab' && !VL.loading && Date.now() - (VL.last || 0) > 1600) {
            VL.last = Date.now();
            vlLoad();
          }
        } catch (e) { /* 忽略 */ }
        return r;
      };
    }

    /* 先展示 STATE 里已有的体检结果（通常首屏轮询已拿到） */
    try {
      const au = STATE && STATE.enhanced && STATE.enhanced.sysaudit;
      if (au && au.items && au.items.length) blSet(au);
    } catch (e) { /* 忽略 */ }
    blRender();
    try { ngRender(true); } catch (e) { /* 忽略 */ }

    /* 页签切换：记录当前页签（用于隐藏全局 KPI），按需加载两页数据 */
    document.addEventListener('click', (e) => {
      if (e.target.closest('#ngScan')) {
        e.preventDefault();
        api('/api/netguard/scan', {}).then((r) => {
          toast((r && r.msg) || (r && r.ok ? '已开始检查' : '检查失败'), r && r.ok ? 'ok' : 'err');
        }).catch(() => toast('检查请求失败', 'err'));
        return;
      }
      if (e.target.closest('#ngCut')) {
        e.preventDefault();
        confirmBox({
          title: '立即断网隔离？',
          body: '<p>只断开<b>本机</b>的网络适配器（不是攻击网络、不会影响其他人），数据不再外传；随时可以在本页点「恢复网络」重新启用。</p>',
          okText: '断网隔离', danger: true,
        }).then((ok) => { if (ok) ngAction('disconnect'); });
        return;
      }
      if (e.target.closest('#ngRestore')) { e.preventDefault(); ngAction('restore'); return; }
      if (e.target.closest('#hdRefresh')) {
        e.preventDefault();
        if (!HD.busy) hdLoad(true).then(() => toast(TX('已重新检查加固状态', '已刷新加固状态'), 'ok'));
        return;
      }
      if (e.target.closest('#hdAllOn')) { e.preventDefault(); hdBulk('all'); return; }
      if (e.target.closest('#hdRestore')) { e.preventDefault(); hdBulk('restore'); return; }
      if (e.target.closest('#vlStart')) { e.preventDefault(); vlAction('start'); return; }
      if (e.target.closest('#vlStop')) { e.preventDefault(); vlAction('stop'); return; }
      const t = e.target.closest('.tab[data-tab]');
      if (!t) return;
      const tab = t.dataset.tab || '';
      document.body.dataset.tab = tab;
      if (tab === 'net') {
        NG.sig = '';
        try { ngRender(true); } catch (err) { /* 忽略 */ }
      }
      if (tab === 'harden') {
        try { setPageMeta('harden'); } catch (err) { /* 忽略 */ }
        if (!HD.data) hdLoad(false); else { HD.sig = ''; hdRender(); }
      }
      if (tab === 'vmlab') {
        try { setPageMeta('vmlab'); } catch (err) { /* 忽略 */ }
        VL.last = 0;
        vlLoad(true);
      }
      if (tab === 'baseline') {
        if (!BL.res || !BL.res.items || !BL.res.items.length) blLoadStatus();
        else { blRender(); blLoadStatus(); }
      } else if (tab === 'startup') {
        suOpen();
      }
    });
    document.addEventListener('change', (e) => {
      if (e.target && e.target.id === 'ngAuto') {
        ngAction('auto', { enabled: !!e.target.checked });
        return;
      }
      if (e.target && e.target.getAttribute && e.target.getAttribute('data-hd-id')) {
        hdToggle(e.target.getAttribute('data-hd-id'), !!e.target.checked, e.target);
      }
    });
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();

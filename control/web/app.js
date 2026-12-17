'use strict';
(() => {
  const $ = id => document.getElementById(id);
  const views = {
    overview: ['Overview', 'A shared view of your users, folders, and access.', '', ''],
    users: ['Users', 'Users and their access to shared folders.', 'Configured users', 'Search users'],
    folders: ['Shared folders', 'Shared storage and the people who can access it.', 'Configured folders', 'Search folders'],
    access: ['Access permissions', 'Every user and folder, in one permission matrix.', 'Folder access', 'Search users or folders']
  };
  let snapshot = null, csrf = '', username = '', view = 'users', page = 1;
  let refreshing = false, toastTimer, oidcLogin;
  const esc = value => String(value).replace(/[&<>"']/g, character => ({'&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;'}[character]));
  const icon = name => `<svg class="icon" aria-hidden="true"><use href="#i-${name}"/></svg>`;
  const badge = grant => grant === 'rw' ? '<span class="badge rw">Read &amp; write</span>' : grant === 'ro' ? '<span class="badge ro">Read only</span>' : '<span class="badge none">No access</span>';
  const date = value => new Date(value).toLocaleString(undefined, {month:'short', day:'numeric', hour:'2-digit', minute:'2-digit'});
  const countLabel = (count, singular, plural = `${singular}s`) => `${count} ${count === 1 ? singular : plural}`;
  const show = (element, visible = true) => { element.hidden = !visible; };

  function setTheme(theme) {
    document.documentElement.dataset.theme = theme;
    $('theme-toggle').setAttribute('aria-label', `Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`);
  }
  let initialTheme = 'light';
  try { initialTheme = localStorage.getItem('admin-theme') || 'light'; } catch (_) { /* Storage is optional. */ }
  setTheme(initialTheme === 'dark' ? 'dark' : 'light');
  $('theme-toggle').addEventListener('click', () => {
    const theme = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
    setTheme(theme);
    try { localStorage.setItem('admin-theme', theme); } catch (_) { /* Storage is optional. */ }
  });

  async function api(path, options = {}) {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), options.method === 'POST' && path === 'changes' ? 85000 : 15000);
    try {
      const response = await fetch(`/api/${path}`, {...options, credentials:'same-origin', signal:controller.signal, headers:{'Content-Type':'application/json', 'X-CSRF-Token':csrf, ...(options.headers || {})}});
      const data = await response.json();
      if (!response.ok) {
        if (path === 'session' && (response.ok || response.status === 401)) oidcLogin = data.oidc === true;
        if (response.status === 401 && path !== 'login') signedOut();
        const error = new Error(data.error || 'The request could not be completed.');
        error.status = response.status;
        throw error;
      }
      return data;
    } catch (error) {
      if (error.name === 'AbortError') throw new Error('The server took too long to respond. Please try again.');
      if (error instanceof TypeError) throw new Error('Could not reach the server. Check your connection and try again.');
      throw error;
    } finally { clearTimeout(timeout); }
  }

  function signedOut() {
    csrf = ''; username = ''; snapshot = null;
    if ($('details-dialog').open) $('details-dialog').close();
    if ($('editor-dialog').open) $('editor-dialog').close();
    closeMenu();
    show($('app-view'), false); show($('login-view'));
    $('password').value = '';
    show($('login-form'), oidcLogin === false);
    show($('oidc-login'), oidcLogin === true);
    if (oidcLogin !== undefined) $(oidcLogin ? 'oidc-login' : 'username').focus();
    document.title = 'Sign in · Unified Files';
  }

  async function signedIn(session) {
    csrf = session.csrf_token; username = session.username;
    $('account-name').textContent = username;
    $('account-avatar').textContent = username.charAt(0).toUpperCase();
    show($('login-view'), false); show($('app-view'));
    navigate();
    await refresh();
  }

  $('login-form').addEventListener('submit', async event => {
    event.preventDefault();
    const button = $('login-submit');
    button.disabled = true; button.textContent = 'Signing in…';
    show($('login-error'), false);
    try {
      const session = await api('login', {method:'POST', body:JSON.stringify({username:$('username').value, password:$('password').value})});
      $('password').value = '';
      await signedIn(session);
    } catch (error) {
      $('login-error').textContent = error.message; show($('login-error'));
    } finally {
      button.disabled = false; button.innerHTML = `Sign in ${icon('arrow')}`;
    }
  });
  $('password-toggle').addEventListener('click', () => {
    const visible = $('password').type === 'password';
    $('password').type = visible ? 'text' : 'password';
    $('password-toggle').setAttribute('aria-label', visible ? 'Hide password' : 'Show password');
    $('password-toggle').setAttribute('aria-pressed', String(visible));
  });
  $('logout').addEventListener('click', async () => {
    $('logout').disabled = true;
    try {
      const result = await api('logout', {method:'POST', body:'{}'});
      // With single sign-on, also end the provider session, which signs out its other apps
      if (result && typeof result.redirect === 'string' && result.redirect.startsWith('https://')) { location.assign(result.redirect); return; }
      signedOut();
    }
    catch (error) { toast(error.message); }
    finally { $('logout').disabled = false; }
  });

  async function refresh() {
    if (refreshing) return;
    refreshing = true;
    $('refresh').disabled = true;
    $('table-wrap').setAttribute('aria-busy', 'true');
    show($('page-error'), false);
    try {
      const data = await api('state');
      // A sign-out while the request was in flight must not restore old data.
      if (!csrf) return;
      snapshot = data;
      setCapabilities();
      $('nav-user-count').textContent = snapshot.users.length;
      $('nav-folder-count').textContent = snapshot.folders.length;
      $('last-updated').textContent = `Refreshed ${date(snapshot.read_at)}`;
      $('export').disabled = false;
      render();
    } catch (error) {
      $('page-error').textContent = error.message; show($('page-error'));
      $('last-updated').textContent = snapshot ? 'Refresh failed · showing previous data' : 'Configuration unavailable';
      if (!snapshot) {
        $('table-total').textContent = 'Configuration unavailable';
        $('table-head').replaceChildren(); $('table-body').replaceChildren();
        $('empty-title').textContent = 'Unable to load configuration';
        $('empty-description').textContent = 'Use Refresh to try again.';
        show($('empty-state'));
      }
    } finally {
      refreshing = false;
      $('refresh').disabled = false;
      $('table-wrap').setAttribute('aria-busy', 'false');
    }
  }
  $('refresh').addEventListener('click', refresh);

  function closeMenu() {
    document.body.classList.remove('sidebar-open');
    $('menu-toggle').setAttribute('aria-expanded', 'false');
  }
  $('menu-toggle').addEventListener('click', () => {
    const open = document.body.classList.toggle('sidebar-open');
    $('menu-toggle').setAttribute('aria-expanded', String(open));
    if (open) document.querySelector('.nav-link.active')?.focus();
  });
  $('sidebar-backdrop').addEventListener('click', closeMenu);
  document.addEventListener('keydown', event => {
    if (event.key === 'Escape' && document.body.classList.contains('sidebar-open')) { closeMenu(); $('menu-toggle').focus(); }
  });

  function navigate() {
    const requested = location.hash.slice(1);
    view = Object.hasOwn(views, requested) ? requested : 'users';
    page = 1; $('search').value = ''; $('permission-filter').value = 'all';
    const [title, description, heading, placeholder] = views[view];
    $('page-title').textContent = title; $('topbar-page').textContent = title;
    $('page-description').textContent = description;
    $('table-heading').textContent = heading;
    $('search').placeholder = placeholder; $('search').setAttribute('aria-label', placeholder);
    document.title = `${title} · Unified Files`;
    for (const link of document.querySelectorAll('[data-view]')) {
      const active = link.dataset.view === view;
      link.classList.toggle('active', active);
      if (active) link.setAttribute('aria-current', 'page'); else link.removeAttribute('aria-current');
    }
    closeMenu();
    show($('overview'), view === 'overview'); show($('list-card'), view !== 'overview');
    $('data-table').classList.toggle('matrix', view === 'access');
    $('table-wrap').setAttribute('aria-busy', String(!snapshot));
    if (snapshot) { setCapabilities(); render(); }
  }
  window.addEventListener('hashchange', navigate);
  $('search').addEventListener('input', () => { page = 1; render(); });
  $('permission-filter').addEventListener('change', () => { page = 1; render(); });
  $('page-size').addEventListener('change', () => { page = 1; render(); });
  $('page-prev').addEventListener('click', () => { page--; render(); });
  $('page-next').addEventListener('click', () => { page++; render(); });

  function detailsButton(kind, name) {
    return `<button class="details-button" data-kind="${kind}" data-name="${esc(name)}" aria-label="View ${kind === 'user' ? 'user' : 'folder'} ${esc(name)}">Details ${icon('arrow')}</button>`;
  }
  function userIdentity(user) {
    return `<button class="name-button name-cell" data-kind="user" data-name="${esc(user.name)}"><span class="avatar">${esc(user.name.charAt(0).toUpperCase())}</span><span><span class="cell-name">${esc(user.name)}</span><span class="cell-subtitle">Shared identity</span></span></button>`;
  }
  function folderIdentity(folder) {
    return `<button class="name-button name-cell" data-kind="folder" data-name="${esc(folder.name)}"><span class="avatar violet">${icon('folder')}</span><span><span class="cell-name">${esc(folder.name)}</span><span class="cell-subtitle">Shared folder</span></span></button>`;
  }
  function grantSummary(rw, ro) {
    return `<span class="permission-stack">${rw ? `<span class="badge rw">${rw} read &amp; write</span>` : ''}${ro ? `<span class="badge ro">${ro} read only</span>` : ''}${!rw && !ro ? '<span class="text-muted">No access granted</span>' : ''}</span>`;
  }
  function matchesGrants(grants, filter) {
    return filter === 'all' || (filter === 'none' ? grants.length === 0 : grants.includes(filter));
  }
  function render() {
    if (!snapshot) return;
    if (view === 'overview') { renderOverview(); return; }
    const query = $('search').value.trim().toLowerCase();
    const filter = $('permission-filter').value;
    const size = Number($('page-size').value);
    let rows = [], folders = snapshot.folders;
    if (view === 'users') {
      rows = snapshot.users.filter(user => user.name.toLowerCase().includes(query) && matchesGrants([...(user.read_write ? ['rw'] : []), ...(user.read_only ? ['ro'] : [])], filter));
      $('table-head').innerHTML = '<tr><th scope="col">User</th><th scope="col">Folders</th><th scope="col">Permissions</th><th scope="col">Actions</th></tr>';
    } else if (view === 'folders') {
      rows = snapshot.folders.filter(folder => `${folder.name} ${folder.path}`.toLowerCase().includes(query) && matchesGrants(Object.values(folder.grants), filter));
      $('table-head').innerHTML = '<tr><th scope="col">Folder</th><th scope="col">Storage path</th><th scope="col">Access</th><th scope="col">Actions</th></tr>';
    } else {
      const userMatches = snapshot.users.filter(user => user.name.toLowerCase().includes(query));
      const folderMatches = snapshot.folders.filter(folder => folder.name.toLowerCase().includes(query));
      // A folder search narrows columns; a user search keeps the folder context.
      if (query && !userMatches.length) folders = folderMatches;
      rows = snapshot.users.filter(user => (!query || userMatches.includes(user) || folderMatches.length) && matchesGrants(folders.map(folder => folder.grants[user.name]).filter(Boolean), filter));
      if (!folders.length && query) rows = [];
      $('table-head').innerHTML = `<tr><th scope="col">User / Folder</th>${folders.map(folder => `<th scope="col"><button data-kind="folder" data-name="${esc(folder.name)}">${esc(folder.name)}</button></th>`).join('')}</tr>`;
    }
    const pages = Math.max(1, Math.ceil(rows.length / size));
    page = Math.min(Math.max(1, page), pages);
    const start = (page - 1) * size;
    const visible = rows.slice(start, start + size);
    $('table-body').innerHTML = visible.map(row => {
      if (view === 'users') return `<tr><td>${userIdentity(row)}</td><td><span class="folder-count">${icon('folder')}<strong>${row.read_write + row.read_only}</strong></span></td><td>${grantSummary(row.read_write, row.read_only)}</td><td>${detailsButton('user', row.name)}</td></tr>`;
      if (view === 'folders') {
        const grants = Object.values(row.grants);
        return `<tr><td>${folderIdentity(row)}</td><td><code>${esc(row.path)}</code></td><td>${grantSummary(grants.filter(value => value === 'rw').length, grants.filter(value => value === 'ro').length)}</td><td>${detailsButton('folder', row.name)}</td></tr>`;
      }
      return `<tr><td>${userIdentity(row)}</td>${folders.map(folder => `<td>${badge(folder.grants[row.name])}</td>`).join('')}</tr>`;
    }).join('');
    const total = view === 'folders' ? snapshot.folders.length : snapshot.users.length;
    $('table-total').textContent = view === 'access' ? `${countLabel(snapshot.users.length, 'user')} · ${countLabel(snapshot.folders.length, 'folder')}` : `${countLabel(total, view === 'users' ? 'user' : 'folder')} in your configuration`;
    $('result-count').textContent = rows.length ? `${start + 1}–${Math.min(start + size, rows.length)} of ${rows.length}` : '0 results';
    $('page-number').textContent = String(page);
    $('page-prev').disabled = page <= 1;
    $('page-next').disabled = page >= pages;
    $('empty-title').textContent = query || filter !== 'all' ? 'No results found' : `No ${view === 'folders' ? 'folders' : 'users'} configured`;
    $('empty-description').textContent = query || filter !== 'all' ? 'Try a different search or filter.' : 'Configured entries will appear here.';
    show($('empty-state'), !rows.length);
  }

  function renderOverview() {
    const grants = snapshot.folders.flatMap(folder => Object.values(folder.grants));
    const rw = grants.filter(grant => grant === 'rw').length, ro = grants.filter(grant => grant === 'ro').length;
    const stat = (title, number, detail, symbol) => `<article class="card stat-card"><div><div class="stat-label">${title}</div><div class="stat-value">${number}</div><div class="stat-label">${detail}</div></div><div class="stat-icon">${icon(symbol)}</div></article>`;
    $('overview').innerHTML = `<div class="stats">${stat('Configured users', snapshot.users.length, 'Shared identities', 'users')}${stat('Shared folders', snapshot.folders.length, 'Managed storage locations', 'folder')}${stat('Access grants', grants.length, `${rw} read &amp; write · ${ro} read only`, 'shield')}</div>
      <div class="overview-grid"><section class="card"><div class="card-heading"><div><h2>Your configuration</h2><span class="text-muted">Users, storage, and access in one place</span></div></div><div class="overview-body"><a class="overview-link" href="#users"><span>${icon('users')}<span><strong>Users</strong><small>Browse identities and folder access</small></span></span>${icon('arrow')}</a><a class="overview-link" href="#folders"><span>${icon('folder')}<span><strong>Shared folders</strong><small>See storage paths and assigned permissions</small></span></span>${icon('arrow')}</a><a class="overview-link" href="#access"><span>${icon('shield')}<span><strong>Access permissions</strong><small>Compare access across every folder</small></span></span>${icon('arrow')}</a></div></section>
      <section class="card"><div class="card-heading"><div><h2>One access policy</h2><span class="text-muted">Designed for consistent access across protocols</span></div></div><div class="overview-body"><p>Folder grants belong to your users. The control plane uses the same configuration for Samba and SFTPGo.</p><div class="protocol-list"><span class="badge neutral">SMB</span><span class="badge neutral">SFTP</span><span class="badge neutral">WebDAV</span><span class="badge neutral">WebClient</span></div><p>These are supported access methods. This page does not indicate which services are currently running.</p><div class="legend"><span><span class="legend-dot"></span>Read &amp; write</span><span><span class="legend-dot blue"></span>Read only</span></div></div></section></div>`;
  }

  function details(kind, name) {
    if (!snapshot) return;
    const isUser = kind === 'user';
    const entry = (isUser ? snapshot.users : snapshot.folders).find(item => item.name === name);
    if (!entry) return;
    $('details-title').textContent = name;
    $('details-kind').textContent = isUser ? 'USER DETAILS' : 'FOLDER DETAILS';
    let pairs, facts, description;
    if (isUser) {
      pairs = snapshot.folders.filter(folder => folder.grants[name]).map(folder => [folder.name, folder.grants[name]]);
      facts = `<div class="detail-fact"><span>Username</span><strong>${esc(name)}</strong></div><div class="detail-fact"><span>Accessible folders</span><strong>${pairs.length}</strong></div><div class="detail-fact"><span>Pocket ID</span><strong>${entry.oidc ? "Linked" : "Unlinked"}</strong></div>`;
      description = 'Shared identity';
    } else {
      pairs = Object.entries(entry.grants).sort(([a], [b]) => a.localeCompare(b));
      facts = `<div class="detail-fact"><span>Storage path</span><code>${esc(entry.path)}</code></div><div class="detail-fact"><span>Users with access</span><strong>${pairs.length}</strong></div>`;
      description = 'Shared folder';
    }
    $('details-content').innerHTML = `<div class="detail-summary"><span class="avatar ${isUser ? '' : 'violet'}">${isUser ? esc(name.charAt(0).toUpperCase()) : icon('folder')}</span><div><h3>${esc(name)}</h3><p>${description}</p></div></div>${facts}<h3 class="detail-section-title">${isUser ? 'Folder permissions' : 'User permissions'}</h3>${pairs.length ? `<div class="detail-list">${pairs.map(([label, grant]) => `<div class="detail-list-row"><span>${esc(label)}</span>${badge(grant)}</div>`).join('')}</div>` : '<p class="text-muted">No access has been granted.</p>'}<p class="detail-note">${isUser ? 'Credentials are managed by the control plane. Passwords are never displayed in the admin console.' : 'This view reads configuration only. It does not open, inspect, or change folder contents.'}</p>`;
    selectedEntry = {kind, name};
    show($('details-edit'), !snapshot.read_only);
    show($('details-delete'), !snapshot.read_only);
    $('details-edit').textContent = isUser ? 'Edit user' : 'Edit folder';
    $('details-delete').textContent = isUser ? 'Remove user' : 'Remove folder';
    $('details-dialog').showModal();
  }
  $('table-wrap').addEventListener('click', event => {
    const button = event.target.closest('button[data-kind]');
    if (button) details(button.dataset.kind, button.dataset.name);
  });
  $('dialog-close').addEventListener('click', () => $('details-dialog').close());
  $('dialog-done').addEventListener('click', () => $('details-dialog').close());
  $('details-dialog').addEventListener('click', event => {
    if (event.target !== $('details-dialog')) return;
    const rect = $('details-dialog').getBoundingClientRect();
    if (event.clientX < rect.left || event.clientX > rect.right || event.clientY < rect.top || event.clientY > rect.bottom) $('details-dialog').close();
  });

  let selectedEntry = null, editorRequest = null, editorAction = '', editorRevision = '', saving = false;

  function setCapabilities() {
    const writable = snapshot && !snapshot.read_only;
    $('sidebar-mode').textContent = writable ? 'Management enabled' : 'Read-only preview';
    $('mode-title').textContent = writable ? 'Manage shared access' : 'Read-only preview';
    $('mode-description').textContent = writable ? 'Changes apply to all access methods. Review the impact before saving.' : 'Browse your configuration. Changes are disabled for this console.';
    $('mode-badge').textContent = writable ? 'Validation' : 'Preview';
    show($('create-entry'), writable && (view === 'users' || view === 'folders'));
    $('create-entry').textContent = view === 'folders' ? 'Add folder' : 'Add user';
  }

  function openEditor(action, name = '') {
    if (!snapshot || snapshot.read_only) return;
    const isUser = action.endsWith('_user'), creating = action.startsWith('create_'), removing = action.startsWith('delete_');
    editorAction = action; editorRevision = snapshot.revision; editorRequest = null;
    $('editor-form').reset();
    $('editor-kind').textContent = isUser ? 'USER' : 'SHARED FOLDER';
    $('editor-title').textContent = `${removing ? 'Remove' : creating ? 'Add' : 'Edit'} ${isUser ? 'user' : 'folder'}${name ? ` · ${name}` : ''}`;
    $('editor-description').textContent = removing ? (isUser ? 'This removes the login and all of its folder grants. Files remain intact.' : 'This removes the share from the configuration. The directory and every file remain intact.') : isUser ? 'Use the same identity and folder permissions across file access methods.' : 'Register a folder directly below /srv/files. An existing directory is reused; a missing directory is created.';
    $('entry-name').value = name; $('entry-name').readOnly = !creating;
    $('entry-name').maxLength = isUser ? 32 : 64;
    $('entry-name').pattern = isUser ? '[A-Za-z][A-Za-z0-9_-]{0,31}' : '[A-Za-z0-9][A-Za-z0-9._-]{0,63}';
    $('name-help').textContent = isUser ? 'Start with a letter; use letters, digits, underscores, or hyphens.' : 'Use letters, digits, dots, underscores, or hyphens. Folder names are fixed after creation.';
    show($('editor-name-field'), !removing);
    $('entry-name').required = !removing;
    show($('editor-password-field'), isUser && !removing);
    $('entry-password').required = isUser && creating;
    $('entry-password').disabled = !isUser || removing;
    $('entry-password').value = ''; $('entry-password').type = 'password';
    $('entry-password-toggle').setAttribute('aria-label', 'Show new password');
    $('entry-password-toggle').setAttribute('aria-pressed', 'false');
    show($('password-optional'), !creating);
    const editIdentity = action === 'update_user';
    const identity = editIdentity ? snapshot.users.find(user => user.name === name)?.oidc : undefined;
    show($('editor-oidc'), editIdentity);
    $('editor-oidc').disabled = !editIdentity;
    $('oidc-issuer').value = identity?.issuer || '';
    $('oidc-subject').value = identity?.subject || '';
    requireIdentityPair();
    show($('editor-grants'), !removing);
    $('grants-title').textContent = isUser ? 'Folder permissions' : 'User permissions';
    const peers = isUser ? snapshot.folders : snapshot.users;
    $('grant-fields').replaceChildren();
    if (!removing) {
      for (const [index, peer] of peers.entries()) {
        const row = document.createElement('div'); row.className = 'grant-field';
        const label = document.createElement('label'); label.htmlFor = `grant-${index}`; label.textContent = peer.name;
        const select = document.createElement('select'); select.id = `grant-${index}`; select.dataset.peer = peer.name;
        for (const [value, text] of [['', 'No access'], ['ro', 'Read only'], ['rw', 'Read & write']]) {
          const option = document.createElement('option'); option.value = value; option.textContent = text; select.append(option);
        }
        select.value = creating ? '' : isUser ? (peer.grants[name] || '') : (snapshot.folders.find(folder => folder.name === name)?.grants[peer.name] || '');
        row.append(label, select); $('grant-fields').append(row);
      }
      if (!peers.length) { const empty = document.createElement('p'); empty.className = 'field-help'; empty.textContent = `No ${isUser ? 'folders' : 'users'} are configured yet. You can assign permissions later.`; $('grant-fields').append(empty); }
    }
    show($('delete-confirm-field'), removing);
    $('delete-confirm').required = removing; $('delete-confirm').value = '';
    $('delete-confirm').dataset.expected = name;
    show($('editor-fields')); show($('editor-review'), false); show($('editor-back'), false);
    show($('editor-error'), false); show($('editor-progress'), false);
    $('apply-confirm').required = false;
    $('editor-submit').textContent = 'Review changes';
    $('details-dialog').close(); $('editor-dialog').showModal();
    (removing ? $('delete-confirm') : creating ? $('entry-name') : isUser ? $('entry-password') : $('editor-submit')).focus();
  }

  $('create-entry').addEventListener('click', () => openEditor(view === 'folders' ? 'create_folder' : 'create_user'));
  $('details-edit').addEventListener('click', () => { if (selectedEntry) openEditor(`update_${selectedEntry.kind}`, selectedEntry.name); });
  $('details-delete').addEventListener('click', () => { if (selectedEntry) openEditor(`delete_${selectedEntry.kind}`, selectedEntry.name); });
  $('entry-password-toggle').addEventListener('click', () => {
    const visible = $('entry-password').type === 'password';
    $('entry-password').type = visible ? 'text' : 'password';
    $('entry-password-toggle').setAttribute('aria-label', visible ? 'Hide new password' : 'Show new password');
    $('entry-password-toggle').setAttribute('aria-pressed', String(visible));
  });
  $('generate-password').addEventListener('click', () => {
    const values = crypto.getRandomValues(new Uint8Array(24));
    const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
    $('entry-password').value = Array.from(values, value => alphabet[value % alphabet.length]).join('');
    $('entry-password').type = 'text';
    $('entry-password-toggle').setAttribute('aria-label', 'Hide new password');
    $('entry-password-toggle').setAttribute('aria-pressed', 'true');
  });
  function requireIdentityPair() {
    $('oidc-issuer').required = $('oidc-subject').value.trim() !== '';
    $('oidc-subject').required = $('oidc-issuer').value.trim() !== '';
  }
  $('editor-oidc').addEventListener('input', requireIdentityPair);

  function closeEditor() { if (!saving) $('editor-dialog').close(); }
  $('editor-close').addEventListener('click', closeEditor);
  $('editor-cancel').addEventListener('click', closeEditor);
  $('editor-dialog').addEventListener('cancel', event => { if (saving) event.preventDefault(); });
  $('editor-dialog').addEventListener('close', () => { $('entry-password').value = ''; editorRequest = null; $('editor-form').reset(); });
  $('editor-back').addEventListener('click', () => {
    if (saving) return;
    editorRequest = null;
    show($('editor-fields')); show($('editor-review'), false); show($('editor-back'), false);
    $('apply-confirm').required = false; $('apply-confirm').checked = false;
    $('editor-submit').textContent = 'Review changes';
  });
  $('editor-form').addEventListener('submit', async event => {
    event.preventDefault();
    if (saving) return;
    show($('editor-error'), false);
    if (!editorRequest) {
      const removing = editorAction.startsWith('delete_'), creating = editorAction.startsWith('create_'), isUser = editorAction.endsWith('_user');
      const name = removing ? $('delete-confirm').dataset.expected : $('entry-name').value;
      if (removing && $('delete-confirm').value !== name) { $('editor-error').textContent = 'The confirmation name does not match.'; show($('editor-error')); return; }
      const request = {revision:editorRevision, action:editorAction, name};
      if (isUser && !removing && $('entry-password').value) request.password = $('entry-password').value;
      const changes = [];
      if (creating || removing) changes.push(`${creating ? 'Add' : 'Remove'} ${isUser ? 'user' : 'folder'} “${name}”.`);
      if (request.password) changes.push(creating ? 'Set the new login password.' : 'Replace the login password.');
      if (editorAction === 'update_user') {
        const issuer = $('oidc-issuer').value.trim(), subject = $('oidc-subject').value.trim();
        const previous = snapshot.users.find(user => user.name === name)?.oidc;
        if (issuer !== (previous?.issuer || '') || subject !== (previous?.subject || '')) {
          request.oidc = {issuer, subject};
          if (subject) changes.push(`${previous ? 'Replace the link with' : 'Link'} Pocket ID subject “${subject}” from ${issuer}.`);
          else changes.push('Unlink the Pocket ID identity.');
        }
      }
      if (!removing) {
        request.grants = {};
        for (const select of $('grant-fields').querySelectorAll('select')) {
          if (select.value) request.grants[select.dataset.peer] = select.value;
          const previous = creating ? '' : isUser ? snapshot.folders.find(folder => folder.name === select.dataset.peer)?.grants[name] || '' : snapshot.folders.find(folder => folder.name === name)?.grants[select.dataset.peer] || '';
          if (previous !== select.value) changes.push(`${select.dataset.peer}: ${select.value === 'rw' ? 'read & write' : select.value === 'ro' ? 'read only' : 'no access'}.`);
        }
      }
      if (removing) changes.push(isUser ? 'Remove all folder grants for this user. Keep all files.' : 'Stop publishing this folder. Keep the directory and all files.');
      if (!changes.length) { toast('No changes to apply.'); return; }
      editorRequest = request;
      $('review-summary').replaceChildren();
      for (const text of changes) { const row = document.createElement('div'); row.className = 'detail-list-row'; row.textContent = text; $('review-summary').append(row); }
      show($('editor-fields'), false); show($('editor-review')); show($('editor-back'));
      $('apply-confirm').required = true;
      $('editor-submit').textContent = 'Apply changes';
      $('apply-confirm').focus();
      return;
    }
    saving = true;
    for (const id of ['editor-submit', 'editor-cancel', 'editor-close', 'editor-back']) $(id).disabled = true;
    $('editor-submit').textContent = 'Applying…'; show($('editor-progress'));
    try {
      const result = await api('changes', {method:'POST', body:JSON.stringify(editorRequest)});
      $('editor-dialog').close();
      await refresh();
      toast(result.message);
    } catch (error) {
      $('editor-error').textContent = error.message; show($('editor-error'));
    } finally {
      saving = false; show($('editor-progress'), false);
      for (const id of ['editor-submit', 'editor-cancel', 'editor-close', 'editor-back']) $(id).disabled = false;
      $('editor-submit').textContent = 'Apply changes';
    }
  });

  function toast(message) {
    clearTimeout(toastTimer); $('toast').textContent = message; show($('toast'));
    toastTimer = setTimeout(() => show($('toast'), false), 5000);
  }
  $('export').addEventListener('click', () => {
    if (!snapshot) return;
    const report = {exported_at:new Date().toISOString(), users:snapshot.users.map(({name, read_write, read_only}) => ({name, read_write, read_only})), folders:snapshot.folders};
    const url = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2) + '\n'], {type:'application/json'}));
    const link = document.createElement('a');
    link.href = url; link.download = `unified-files-access-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.append(link); link.click(); link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    toast('Access report exported. Passwords are excluded.');
  });

  (async () => {
    try { await signedIn(await api('session')); }
    catch (error) {
      signedOut();
      if (new URLSearchParams(location.search).get('signin') === 'failed') {
        $('login-error').textContent = 'Sign-in failed. Try again with an approved account.';
        show($('login-error'));
        history.replaceState(null, '', '/');
      } else if (error.message !== 'Please sign in to continue.') { $('login-error').textContent = error.message; show($('login-error')); }
    }
  })();
})();

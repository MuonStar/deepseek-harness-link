window.__ModuleLoader__.load({
  id: 'dsh-link',
  factory: (require) => {
    var module = { exports: {} }
    var exports = module.exports
    var React = require('react')
    var h = React.createElement

    var CSS = `
.dsh-link-settings { display: flex; flex-direction: column; gap: 16px; font: inherit; color: inherit; }
.dsh-link-card { border: 1px solid var(--dsw-alias-border-l2, rgba(127,127,127,.22)); border-radius: 12px; padding: 16px 18px; background: var(--dsw-alias-bg-layer-1, transparent); }
.dsh-link-card h2 { margin: 0 0 12px; font-size: 13px; font-weight: 600; letter-spacing: .02em; color: var(--dsw-alias-text-secondary, inherit); opacity: .8; }
.dsh-link-field { display: flex; flex-direction: column; gap: 6px; margin-bottom: 14px; font-size: 13px; color: var(--dsw-alias-text-secondary, inherit); }
.dsh-link-field input[type=text], .dsh-link-field input[type=password], .dsh-link-field input[type=number] { width: 100%; box-sizing: border-box; padding: 8px 10px; border: 1px solid var(--dsw-alias-border-l2, rgba(127,127,127,.28)); border-radius: 8px; background: var(--dsw-alias-bg-base, transparent); color: inherit; font: inherit; outline: none; }
.dsh-link-field input:focus { border-color: var(--dsw-alias-brand-primary, #4d6bfe); box-shadow: 0 0 0 2px color-mix(in srgb, var(--dsw-alias-brand-primary, #4d6bfe) 25%, transparent); }
.dsh-link-row { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
.dsh-link-check { display: flex; align-items: center; gap: 8px; margin: 2px 0 14px; font-size: 13px; }
.dsh-link-actions { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; }
.dsh-link-btn { padding: 7px 14px; border: 1px solid var(--dsw-alias-border-l2, rgba(127,127,127,.3)); border-radius: 8px; background: transparent; color: inherit; font: inherit; cursor: pointer; }
.dsh-link-btn:hover { background: var(--dsw-alias-bg-layer-2, rgba(127,127,127,.08)); }
.dsh-link-btn-primary { background: var(--dsw-alias-brand-primary, #4d6bfe); border-color: var(--dsw-alias-brand-primary, #4d6bfe); color: #fff; }
.dsh-link-btn-primary:hover { background: var(--dsw-alias-brand-primary, #4d6bfe); opacity: .9; }
.dsh-link-btn:disabled { opacity: .5; cursor: not-allowed; }
.dsh-link-status { display: grid; grid-template-columns: auto 1fr; gap: 7px 16px; font-size: 13px; }
.dsh-link-status .k { color: var(--dsw-alias-text-secondary, inherit); opacity: .75; }
.dsh-link-ok { color: #16a34a; }
.dsh-link-bad { color: #dc2626; }
.dsh-link-note { margin: 12px 0 0; font-size: 12px; line-height: 1.6; color: var(--dsw-alias-text-secondary, inherit); opacity: .75; }
.dsh-link-msg { font-size: 13px; }
@media (max-width: 640px) { .dsh-link-row { grid-template-columns: 1fr; } }
`

    function ensureStyle() {
      if (typeof document === 'undefined' || document.getElementById('dsh-link-settings-css')) return
      var style = document.createElement('style')
      style.id = 'dsh-link-settings-css'
      style.textContent = CSS
      document.head.appendChild(style)
    }

    function settingsUrl() {
      return new URL('api/dsh-link/settings', document.baseURI).toString()
    }

    async function readJson(response) {
      try { return await response.json() } catch { return null }
    }

    function SettingsSection() {
      React.useEffect(function () { ensureStyle() }, [])

      var loadingPair = React.useState(true)
      var loading = loadingPair[0]
      var setLoading = loadingPair[1]
      var settingsPair = React.useState(null)
      var settings = settingsPair[0]
      var setSettings = settingsPair[1]
      var statusPair = React.useState(null)
      var status = statusPair[0]
      var setStatus = statusPair[1]
      var errorPair = React.useState('')
      var error = errorPair[0]
      var setError = errorPair[1]
      var messagePair = React.useState('')
      var message = messagePair[0]
      var setMessage = messagePair[1]
      var savingPair = React.useState(false)
      var saving = savingPair[0]
      var setSaving = savingPair[1]
      var formPair = React.useState({
        relayUrl: '',
        username: '',
        dshPort: '3080',
        hostLabel: '',
        tunnelEnabled: true,
        password: '',
        bindCode: '',
        clearBindCode: false,
      })
      var form = formPair[0]
      var setForm = formPair[1]

      function setField(key, value) {
        setForm(function (prev) {
          var next = {}
          for (var k in prev) next[k] = prev[k]
          next[key] = value
          return next
        })
      }

      async function load(showSpinner) {
        if (showSpinner) setLoading(true)
        setError('')
        try {
          var response = await fetch(settingsUrl(), {
            credentials: 'same-origin',
            cache: 'no-store',
          })
          if (response.status === 401) throw new Error('DSH 登录已失效，请刷新页面')
          var json = await readJson(response)
          if (!response.ok || !json || !json.ok) {
            throw new Error((json && json.error) || ('读取失败（' + response.status + '）'))
          }
          var s = json.settings || {}
          setSettings(s)
          setStatus(json)
          setForm({
            relayUrl: s.relayUrl || '',
            username: s.username || '',
            dshPort: String(s.dshPort || 3080),
            hostLabel: s.hostLabel || '',
            tunnelEnabled: s.tunnelEnabled !== false,
            password: '',
            bindCode: '',
            clearBindCode: false,
          })
        } catch (e) {
          setError(e && e.message ? e.message : '读取失败')
        } finally {
          if (showSpinner) setLoading(false)
        }
      }

      React.useEffect(function () { void load(true) }, [])

      async function submit(e) {
        e.preventDefault()
        setSaving(true)
        setMessage('')
        setError('')
        try {
          var response = await fetch(settingsUrl(), {
            method: 'POST',
            credentials: 'same-origin',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              relayUrl: form.relayUrl,
              username: form.username,
              dshPort: Number(form.dshPort),
              hostLabel: form.hostLabel,
              tunnelEnabled: form.tunnelEnabled,
              password: form.password,
              bindCode: form.bindCode,
              clearBindCode: form.clearBindCode,
            }),
          })
          var json = await readJson(response)
          if (!response.ok || !json || !json.ok) {
            throw new Error((json && json.error) || ('保存失败（' + response.status + '）'))
          }
          setMessage('已保存，重启 DSH 后生效')
          setForm(function (prev) {
            var next = {}
            for (var k in prev) next[k] = prev[k]
            next.password = ''
            next.bindCode = ''
            next.clearBindCode = false
            return next
          })
          await load(false)
        } catch (e) {
          setError(e && e.message ? e.message : '保存失败')
        } finally {
          setSaving(false)
        }
      }

      if (loading) {
        return h('div', { className: 'dsh-link-settings' },
          h('div', { className: 'dsh-link-card' },
            h('h2', null, 'dsh-link'),
            h('p', { className: 'dsh-link-note' }, '加载中…')
          )
        )
      }

      if (!settings) {
        return h('div', { className: 'dsh-link-settings' },
          h('div', { className: 'dsh-link-card' },
            h('h2', null, 'dsh-link'),
            h('p', { className: 'dsh-link-msg dsh-link-bad' }, error || '无法读取设置'),
            h('button', {
              type: 'button',
              className: 'dsh-link-btn',
              onClick: function () { void load(true) },
            }, '重试')
          )
        )
      }

      var st = status || {}
      var state = st.state || {}
      var relay = st.relay || {}

      return h('div', { className: 'dsh-link-settings' },
        h('div', { className: 'dsh-link-card' },
          h('h2', null, '状态'),
          h('div', { className: 'dsh-link-status' },
            h('span', { className: 'k' }, '设备'),
            h('span', null, state.username || settings.username || '-'),
            h('span', { className: 'k' }, '凭据'),
            h('span', { className: state.registered ? 'dsh-link-ok' : 'dsh-link-bad' },
              state.registered ? '已保存' : '未注册'),
            h('span', { className: 'k' }, '中继'),
            h('span', { className: relay.ok ? 'dsh-link-ok' : 'dsh-link-bad' },
              relay.ok
                ? ('可达' + (relay.version ? '（v' + relay.version + '）' : ''))
                : '不可达'),
            h('span', { className: 'k' }, '隧道'),
            h('span', null, settings.tunnelEnabled === false ? '已关闭' : '已启用')
          ),
          state.lastRegError
            ? h('div', { className: 'dsh-link-note dsh-link-bad', role: 'alert' },
                h('strong', null, '注册失败：'),
                h('span', null, String(state.lastRegError.error || 'unknown')),
                h('br'),
                h('span', null, String(state.lastRegError.hint || '')),
                h('br'),
                h('span', { style: { opacity: 0.7 } },
                  '时间：' + String(state.lastRegError.at || '')),
                h('br'),
                h('span', { style: { opacity: 0.7 } },
                  '修好后重启 DSH 会重新注册；成功后本条自动消失。')
              )
            : null
        ),

        h('form', { className: 'dsh-link-card', onSubmit: submit },
          h('h2', null, '连接'),
          h('label', { className: 'dsh-link-field' }, '中继地址',
            h('input', {
              type: 'text',
              value: form.relayUrl,
              spellCheck: false,
              placeholder: 'https://relay.example.com/dsh-relay',
              onChange: function (e) { setField('relayUrl', e.target.value) },
            })
          ),
          h('div', { className: 'dsh-link-row' },
            h('label', { className: 'dsh-link-field' }, '主机名',
              h('input', {
                type: 'text',
                value: form.username,
                spellCheck: false,
                placeholder: 'my-laptop',
                onChange: function (e) { setField('username', e.target.value) },
              })
            ),
            h('label', { className: 'dsh-link-field' }, 'DSH 端口',
              h('input', {
                type: 'number',
                min: 1,
                max: 65535,
                step: 1,
                value: form.dshPort,
                onChange: function (e) { setField('dshPort', e.target.value) },
              })
            )
          ),
          h('label', { className: 'dsh-link-field' }, '连接密码',
            h('input', {
              type: 'password',
              value: form.password,
              autoComplete: 'new-password',
              placeholder: settings.hasPassword ? '已保存，留空不修改' : '至少 8 位',
              onChange: function (e) { setField('password', e.target.value) },
            })
          ),
          h('label', { className: 'dsh-link-field' }, '显示名（可选）',
            h('input', {
              type: 'text',
              value: form.hostLabel,
              placeholder: '笔记本',
              onChange: function (e) { setField('hostLabel', e.target.value) },
            })
          ),
          h('label', { className: 'dsh-link-check' },
            h('input', {
              type: 'checkbox',
              checked: form.tunnelEnabled,
              onChange: function (e) { setField('tunnelEnabled', e.target.checked) },
            }),
            '启用隧道（远控页面经中继转发）'
          ),
          h('label', { className: 'dsh-link-field' }, '一次性接入码（可选）',
            h('input', {
              type: 'text',
              value: form.bindCode,
              autoComplete: 'off',
              placeholder: settings.bindCodeSaved ? '已保存，留空不修改' : 'BC-XXXX-XXXX-XXXX-XXXX-XXXX',
              onChange: function (e) { setField('bindCode', e.target.value) },
            })
          ),
          settings.bindCodeSaved
            ? h('label', { className: 'dsh-link-check' },
                h('input', {
                  type: 'checkbox',
                  checked: form.clearBindCode,
                  onChange: function (e) { setField('clearBindCode', e.target.checked) },
                }),
                '清除已保存的接入码'
              )
            : null,
          h('div', { className: 'dsh-link-actions' },
            h('button', {
              type: 'submit',
              className: 'dsh-link-btn dsh-link-btn-primary',
              disabled: saving,
            }, saving ? '保存中…' : '保存'),
            message ? h('span', { className: 'dsh-link-msg dsh-link-ok' }, message) : null,
            error ? h('span', { className: 'dsh-link-msg dsh-link-bad' }, error) : null
          ),
          h('p', { className: 'dsh-link-note' },
            '密码留空表示不修改。主机名或中继地址改动后，可能需要重新注册或重新绑定。')
        )
      )
    }

    exports.inject = ['slots']
    exports.apply = function (ctx) {
      ctx.slots.inject('settings.section', function () {
        return ctx.slots.register({
          name: 'settings.section',
          id: 'dsh-link',
          order: 50,
          label: function () { return 'dsh-link' },
        }, SettingsSection)
      })
    }

    return module.exports
  },
})

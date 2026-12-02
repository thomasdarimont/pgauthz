import { html, nothing } from 'lit';
import { PgcElement, help, errorBox, loading } from '../base.js';
import './pgc-group-pick.js';
import { api } from '../api.js';
import { t } from '../i18n.js';
import { run, forbiddenText, fmtTime, parseList } from '../util.js';

// Platform → Issuers: the trusted identity providers' bindings, managed
// here for the whole fleet (authz.issuer_bindings). Trust — issuer,
// audience, signing keys — is every pgauthzd's environment (JWT_ISSUERS);
// a row replaces what an environment issuer's tokens may do (stores, DB
// roles, client roles, PEP clients, enabled) and may only narrow it. With a
// reachable pgauthzd callback the effective set is shown too: which issuers
// exist, whose bindings come from a row, and the revision in force.
export class PgcIssuers extends PgcElement {
  static properties = {
    me: { attribute: false },
    d: { state: true },
    busy: { state: true },
    error: { state: true },
    form: { state: true },
    confirming: { state: true },
    saved: { state: true },
    warning: { state: true }, // the issuer a discovery document named instead
    audit: { state: true },
    auditIssuer: { state: true }, // the history's issuer filter ('' = every issuer, the platform's view)
    page: { state: true },
    limit: { state: true },
  };

  constructor() {
    super();
    /** @type {import('../types.js').IssuersResponse|null} */
    this.d = null;
    this.busy = false;
    this.error = '';
    /** @type {import('../types.js').IssuerForm|null} */
    this.form = null;
    this.confirming = '';
    this.saved = '';
    this.warning = '';
    /** @type {import('../types.js').IssuerAuditPage|null} */
    this.audit = null;
    this.page = 1;
    this.limit = 10;
    /** @type {string[]} the cursor each page was reached with (index = page − 1) */
    this.cursors = [''];
  }

  connectedCallback() {
    super.connectedCallback();
    void this._load();
  }

  async _load() {
    const d = await run(this, async () => {
      try {
        return await api.platformIssuers();
      } catch (e) {
        throw new Error(forbiddenText(e));
      }
    });
    if (d) this.d = d;
    await this._goto(1, true);
  }

  // Keyset paging of the history: a page is reached through the cursor the
  // previous page ended with; every cursor seen is kept for the way back.
  async _goto(page, reload = false) {
    if (page < 1 || (!reload && (page === this.page || this.busy))) return;
    if (reload) this.cursors = [''];
    const before = this.cursors[page - 1];
    if (page > 1 && !before) return;
    const p = { limit: this.limit };
    if (before) p.before = before;
    // one issuer's history, or everything (the platform's view); a group's
    // issuer admin sees their groups' rows — pgauthzd's admin API wants an
    // issuer named, so the first of their bindings is the default
    const issuer =
      this.auditIssuer || (this.d && !this.d.platform ? (this.d.bindings?.[0]?.issuer ?? '') : '');
    if (issuer) p.issuer = issuer;
    const r = await run(this, () => api.platformIssuersAudit(p));
    if (!r) return;
    this.audit = r;
    this.page = page;
    const cursors = this.cursors.slice();
    cursors[page] = r.next ?? '';
    this.cursors = cursors;
  }

  _pages() {
    return Math.max(1, Math.ceil((this.audit?.total ?? 0) / this.limit));
  }

  _pager() {
    const pages = this._pages();
    const total = this.audit?.total ?? 0;
    const from = total ? (this.page - 1) * this.limit + 1 : 0;
    const to = total ? Math.min(total, from + (this.audit?.rows.length ?? 0) - 1) : 0;
    return html`<div class="toolbar" data-testid="issuers-audit-pager">
      <span class="muted"
        >${t('Page {p} of {n}', { p: this.page, n: pages })} ·
        ${t('{from}–{to} of {total}', { from, to, total })}</span
      >
      <div class="actions">
        <label class="muted"
          >${t('per page')}
          <select
            data-testid="issuers-audit-limit"
            .value=${String(this.limit)}
            @change=${(e) => {
              this.limit = Number(e.target.value);
              void this._goto(1, true);
            }}
          >
            ${[10, 25, 50, 100].map((n) => html`<option value=${n} ?selected=${n === this.limit}>${n}</option>`)}
          </select></label
        >
        <div class="seg">
          <button
            type="button"
            class="sm"
            ?disabled=${this.page <= 1 || this.busy}
            data-testid="issuers-audit-first"
            @click=${() => this._goto(1)}
          >
            ${t('First')}
          </button>
          <button
            type="button"
            class="sm"
            ?disabled=${this.page <= 1 || this.busy}
            data-testid="issuers-audit-prev"
            @click=${() => this._goto(this.page - 1)}
          >
            ${t('Previous')}
          </button>
          <button
            type="button"
            class="sm"
            ?disabled=${this.page >= pages || !this.audit?.next || this.busy}
            data-testid="issuers-audit-next"
            @click=${() => this._goto(this.page + 1)}
          >
            ${t('Next')}
          </button>
        </div>
      </div>
    </div>`;
  }

  _blank(issuer = '') {
    return {
      issuer,
      alias: '',
      dpop: '',
      stores: '',
      db_roles: '',
      client_db_roles: '{}',
      pep_clients: '{}',
      enabled: true,
      description: '',
      store_group: '',
      jwks_url: '',
      audience: '',
      audiences: '',
      signin_enabled: false,
      signin_auto_login: false,
      discovery_url: '',
      signin_label: '',
      signin_client_id: '',
      signin_client_secret: '',
      isNew: true,
    };
  }

  /** @param {import('../types.js').IssuerBinding} b */
  _edit(b) {
    this.saved = '';
    this.form = {
      issuer: b.issuer,
      alias: b.alias ?? '',
      dpop: b.dpop ?? '',
      stores: b.stores.join('\n'),
      db_roles: b.db_roles.join('\n'),
      client_db_roles: JSON.stringify(b.client_db_roles ?? {}, null, 2),
      pep_clients: JSON.stringify(b.pep_clients ?? {}, null, 2),
      enabled: b.enabled,
      description: b.description ?? '',
      store_group: b.store_group ?? '',
      jwks_url: b.jwks_url ?? '',
      audience: b.audience ?? '',
      audiences: (b.audiences ?? []).join('\n'),
      signin_enabled: !!this.d?.signin?.[b.issuer]?.enabled,
      signin_auto_login: !!this.d?.signin?.[b.issuer]?.auto_login,
      discovery_url: this.d?.signin?.[b.issuer]?.discovery_url ?? '',
      signin_label: this.d?.signin?.[b.issuer]?.label ?? '',
      signin_client_id: this.d?.signin?.[b.issuer]?.client_id ?? '',
      signin_client_secret: '',
      isNew: false,
    };
  }

  // OpenID discovery: the JWKS URL from the issuer URL (the console fetches
  // the provider's .well-known document and reports it; nothing is saved).
  async _discover() {
    const issuer = this.form.issuer?.trim();
    if (!issuer) return;
    const r = await run(this, async () => {
      try {
        return await api.platformIssuerDiscover(issuer, this.form.discovery_url?.trim() || '');
      } catch (err) {
        throw new Error(forbiddenText(err));
      }
    });
    if (!r) return;
    this.form = { ...this.form, jwks_url: r.jwks_uri ?? '' };
    this.warning = r.matches ? '' : r.issuer;
    this.saved = r.matches
      ? t('Discovered: the provider names itself as this issuer; JWKS URL filled in.')
      : '';
  }

  _set(k) {
    return (e) =>
      (this.form = { ...this.form, [k]: e.target.type === 'checkbox' ? e.target.checked : e.target.value });
  }

  // Adding a known value to a list field (the live stores, the per-app DB
  // roles): a search-as-you-type input backed by a datalist, which scales
  // to hundreds of stores; a chosen name becomes one line of the list.
  // Patterns are still typed into the list itself.
  _picker(k, kind, placeholder) {
    const vals = this.d?.known?.[kind] ?? [];
    if (!vals.length) return nothing;
    const have = new Set(parseList(this.form[k] || ''));
    const add = (e) => {
      const v = e.target.value.trim();
      if (!vals.includes(v)) return; // typing continues; a complete known name is taken
      if (!have.has(v)) this.form = { ...this.form, [k]: [...parseList(this.form[k] || ''), v].join('\n') };
      e.target.value = '';
    };
    const listId = `issuers-known-${kind}`;
    return html`<input
        class="picker"
        list=${listId}
        placeholder=${placeholder}
        autocomplete="off"
        data-testid="issuers-pick-${kind}"
        @change=${add}
        @keydown=${(e) => {
          if (e.key === 'Enter') {
            e.preventDefault();
            add(e);
          }
        }}
      />
      <datalist id=${listId}>
        ${vals.filter((v) => !have.has(v)).map((v) => html`<option value=${v}></option>`)}
      </datalist>`;
  }

  async _save(e) {
    e.preventDefault();
    const f = this.form;
    let client_db_roles, pep_clients;
    try {
      client_db_roles = JSON.parse(f.client_db_roles || '{}');
      pep_clients = JSON.parse(f.pep_clients || '{}');
    } catch (err) {
      this.error = t('Client roles and PEP clients must be JSON objects: {err}', { err: err.message });
      return;
    }
    const r = await run(this, async () => {
      try {
        return await api.platformIssuerSave({
          issuer: f.issuer.trim(),
          stores: parseList(f.stores),
          db_roles: parseList(f.db_roles),
          client_db_roles,
          pep_clients,
          enabled: !!f.enabled,
          description: f.description,
          alias: f.alias?.trim().toLowerCase() || '',
          dpop: f.dpop || '',
          store_group: f.store_group || '',
          jwks_url: f.jwks_url?.trim() || '',
          audience: f.audience?.trim() || '',
          audiences: parseList(f.audiences),
        });
      } catch (err) {
        throw new Error(forbiddenText(err));
      }
    });
    if (r && f.store_group && (f.signin_enabled || f.signin_client_id)) {
      // the console as a client at the tenant's provider: one button on the sign-in page
      await run(this, async () => {
        try {
          return await api.platformIssuerSignin({
            issuer: f.issuer.trim(),
            store_group: f.store_group,
            label: f.signin_label?.trim() || '',
            client_id: f.signin_client_id?.trim() || '',
            client_secret: f.signin_client_secret || '',
            enabled: !!f.signin_enabled,
            auto_login: !!f.signin_enabled && !!f.signin_auto_login,
            discovery_url: f.discovery_url?.trim() || '',
          });
        } catch (err) {
          throw new Error(forbiddenText(err));
        }
      });
    }
    if (r) {
      this.saved = t(
        'Saved as revision {n}; every instance with ISSUERS_SOURCE=env+db applies it within its poll interval.',
        {
          n: r.revision,
        },
      );
      this.form = null;
      await this._load();
    }
  }

  async _delete(issuer, storeGroup = '') {
    const r = await run(this, async () => {
      try {
        return await api.platformIssuerDelete(issuer, storeGroup);
      } catch (err) {
        throw new Error(forbiddenText(err));
      }
    });
    this.confirming = '';
    if (r) {
      this.saved = t('Binding removed: the issuer is back to its environment bindings.');
      await this._load();
    }
  }

  _form() {
    const f = this.form;
    const eff = this.d?.effective;
    const known = eff?.available ? (eff.issuers ?? []).map((i) => i.issuer) : [];
    return html`<form class="form card" data-testid="issuers-form" @submit=${(e) => this._save(e)}>
      <h4 class="wide">${f.isNew ? t('New binding') : t('Edit binding')}</h4>
      <h5 class="wide form-section">
        ${t('Identity provider')}
        ${help("Who the tokens come from. Trust itself (keys, audience) is the environment's for a platform issuer and this row's for a group issuer.")}
      </h5>
      <label class="field wide"
        ><span
          >${t('Issuer')}
          ${help("The token's iss, exactly as in the instances' JWT_ISSUERS. A row for an issuer no instance trusts is ignored — a binding can never add trust.")}</span
        ><input
          required
          .value=${f.issuer}
          ?readonly=${!f.isNew}
          list="issuers-known"
          placeholder="https://idp.example.com/realms/tenant-a"
          @input=${this._set('issuer')}
          data-testid="issuers-issuer"
        />
        <datalist id="issuers-known">${known.map((i) => html`<option value=${i}></option>`)}</datalist>
      </label>
      <label class="field"
        ><span
          >${t('Alias')}
          ${help('A short name that stands for the issuer URL wherever an issuer is referenced: the admin API and pgauthzctl (issuers delete tenant-a), the console sign-in (?login=tenant-a, CONSOLE_AUTO_LOGIN). Letters, digits, _ and -; unique.')}</span
        ><input
          class="mono"
          pattern="[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}"
          placeholder="tenant-a"
          .value=${f.alias ?? ''}
          @input=${this._set('alias')}
          data-testid="issuers-alias"
      /></label>
      <label class="field"
        ><span
          >${t('Sender-constrained tokens (DPoP)')}
          ${help("Whether this issuer's access tokens must be bound to a key of the client (DPoP, RFC 9449) and presented with a proof. A binding can only ask for more than the instance does: optional accepts bearer tokens and demands the proof for bound ones, required refuses bearer tokens. Empty: as the instance says.")}</span
        ><select .value=${f.dpop ?? ''} @change=${this._set('dpop')} data-testid="issuers-dpop">
          <option value="" ?selected=${!f.dpop}>${t('as the instance')}</option>
          <option value="optional" ?selected=${f.dpop === 'optional'}>${t('optional')}</option>
          <option value="required" ?selected=${f.dpop === 'required'}>${t('required')}</option>
        </select></label
      >
      <label class="field"
        ><span>${t('Description')}</span
        ><input .value=${f.description} @input=${this._set('description')} data-testid="issuers-description"
      /></label>
      <label class="check"
        ><input
          type="checkbox"
          .checked=${f.enabled}
          @change=${this._set('enabled')}
          data-testid="issuers-enabled"
        />
        ${t('Enabled')}
        ${help('Unchecked, every token of this issuer is refused (401) while its trust stays configured — pause an identity provider without a deploy.')}</label
      >
      <label class="field"
        ><span
          >${t('Store group')}
          ${help("A group issuer (ADR 0017): its tokens reach the stores of this group, as they are at any moment, and the group's admins manage it. With a group the Stores list below stays empty. Empty = a platform issuer bound by patterns.")}</span
        >
        <pgc-group-pick
          .value=${f.store_group ?? ''}
          allow-empty
          placeholder=${t('none — a platform issuer, bound by patterns')}
          testid="issuers-store-group"
          @pick=${(e) => (this.form = { ...this.form, store_group: e.detail })}
        ></pgc-group-pick>
      </label>
      ${
        f.store_group
          ? html`<label class="field wide"
                ><span
                  >${t('Discovery URL')}
                  ${help("Optional: where the provider's openid-configuration is, when not at <issuer>/.well-known/openid-configuration (a proxy, a provider that serves it elsewhere). Used by Discover and, with console sign-in, by the sign-in itself.")}</span
                >
                <input
                  type="url"
                  class="mono"
                  placeholder=${(f.issuer?.trim() || 'https://idp.example/realms/tenant') + '/.well-known/openid-configuration'}
                  .value=${f.discovery_url ?? ''}
                  @input=${this._set('discovery_url')}
                  data-testid="issuers-discovery-url"
                />
              </label>
              ${
                this.warning
                  ? html`<div class="notice warn wide" data-testid="issuers-issuer-mismatch">
                      ${t('The discovery document names the issuer {issuer}, not the one above. Tokens carry that iss — a binding for another issuer never matches them.', { issuer: this.warning })}
                      ${
                        f.isNew
                          ? html`<button
                              type="button"
                              class="small"
                              @click=${() => {
                                this.form = { ...this.form, issuer: this.warning };
                                this.warning = '';
                              }}
                            >
                              ${t('Use {issuer}', { issuer: this.warning })}
                            </button>`
                          : nothing
                      }
                    </div>`
                  : nothing
              }
              <label class="field wide"
                ><span
                  >${t('JWKS URL')}
                  ${help("The provider's signing keys (https). With it this row is the group's own trust anchor: a provider the environment does not list is accepted for the group's stores only. Discover fills it from the issuer URL.")}</span
                >
                <div class="row">
                  <input
                    type="url"
                    class="mono"
                    placeholder="https://idp.example/realms/tenant/protocol/openid-connect/certs"
                    .value=${f.jwks_url ?? ''}
                    @input=${this._set('jwks_url')}
                    data-testid="issuers-jwks-url"
                  />
                  <button
                    type="button"
                    class="small"
                    @click=${() => this._discover()}
                    ?disabled=${this.busy}
                    data-testid="issuers-discover"
                  >
                    ${t('Discover')}
                  </button>
                </div>
              </label>
              <label class="field"
                ><span
                  >${t('Audience')}
                  ${help("The `aud` the provider puts into tokens for this API — a client id (Keycloak) or the API's URI (others). Required with a JWKS URL; further accepted values go below, one per line.")}</span
                >
                <input
                  class="mono"
                  .value=${f.audience ?? ''}
                  @input=${this._set('audience')}
                  data-testid="issuers-audience"
              /></label>
              <label class="field"
                ><span>${t('Further audiences')}</span>
                <textarea
                  class="list"
                  rows="2"
                  .value=${f.audiences ?? ''}
                  @input=${this._set('audiences')}
                  data-testid="issuers-audiences"
                ></textarea>
              </label>
              <label class="check wide"
                ><input
                  type="checkbox"
                  .checked=${!!f.signin_enabled}
                  @change=${this._set('signin_enabled')}
                  data-testid="issuers-signin-enabled"
                />
                <span
                  >${t('Console sign-in through this provider')}
                  ${help("Register the console as a client at this identity provider (authorization code with PKCE, redirect URI as the platform's). The sign-in page then offers a button for it, and its people reach the console with whatever the console store grants them. The client secret stays in the console's own database.")}</span
                ></label
              >
              ${
                f.signin_enabled
                  ? html`<label class="field"
                        ><span>${t('Button label')}</span>
                        <input
                          .value=${f.signin_label ?? ''}
                          placeholder=${f.store_group}
                          @input=${this._set('signin_label')}
                          data-testid="issuers-signin-label"
                      /></label>
                      <label class="field"
                        ><span>${t('Client id')}</span>
                        <input
                          class="mono"
                          .value=${f.signin_client_id ?? ''}
                          @input=${this._set('signin_client_id')}
                          data-testid="issuers-signin-client-id"
                      /></label>
                      <label class="field"
                        ><span>${t('Client secret')} ${help('Leave empty to keep the stored one.')}</span>
                        <input
                          type="password"
                          class="mono"
                          autocomplete="new-password"
                          .value=${f.signin_client_secret ?? ''}
                          @input=${this._set('signin_client_secret')}
                          data-testid="issuers-signin-secret"
                      /></label>
                      <label class="check wide"
                        ><input
                          type="checkbox"
                          .checked=${!!f.signin_auto_login}
                          @change=${(e) => (this.form = { ...this.form, signin_auto_login: e.target.checked })}
                          data-testid="issuers-signin-auto-login"
                        />
                        <span
                          >${t('Sign people in here automatically')}
                          ${help("A signed-out visitor is sent to this provider without the chooser. One provider at most does this (the platform's takes precedence, CONSOLE_AUTO_LOGIN). The chooser stays reachable after a sign-out and at ?login=select; ?login=<issuer> deep-links into one provider.")}</span
                        ></label
                      >`
                  : nothing
              }`
          : nothing
      }
      <h5 class="wide form-section">
        ${t('Scope')}
        ${help('Which stores the tokens of this issuer may ask about. Every other setting below applies within this scope.')}
      </h5>
      ${
        f.store_group
          ? html`<p class="help wide">
              ${t("A group issuer's tokens reach the stores of its group, as the membership is at any moment (Platform → Groups).")}
            </p>`
          : html`<label class="field wide"
              ><span
                >${t('Stores')}
                ${help('One anchored pattern per line (docs, tenant_a_.*). Tokens of this issuer may ask about these stores only. Must stay within what the environment binds — a row narrows, never widens; empty only when the environment leaves the issuer unbound.')}</span
              ><textarea
                class="list"
                rows="3"
                .value=${f.stores}
                @input=${this._set('stores')}
                data-testid="issuers-stores"
              ></textarea>
              ${this._picker('stores', 'stores', t('Add a store…'))}
            </label>`
      }
      <h5 class="wide form-section">
        ${t('Database roles')}
        ${help("pgauthzd can run a request as a per-application PostgreSQL role (namespaced types are then enforced per calling application). The role comes from the token's DB_ROLE_CLAIM, else from the client map here, else from the instance's global map. DB roles is the allow-list for everything this issuer yields; a token yielding another role is refused (403).")}
      </h5>
      <label class="field"
        ><span
          >${t('DB roles')}
          ${help('Anchored patterns of the per-app DB roles tokens of this issuer may yield, by claim or by the client map. Empty = unrestricted (a startup warning per unbound issuer; REQUIRE_DB_ROLE_BINDING makes it an error). The picker offers the per-app roles of this database: NOLOGIN roles that are members of authz_reader — what pgauthzd will assume.')}</span
        ><textarea
          class="list"
          rows="3"
          .value=${f.db_roles}
          @input=${this._set('db_roles')}
          data-testid="issuers-db-roles"
        ></textarea>
        ${this._picker('db_roles', 'db_roles', t('Add a DB role…'))}
      </label>
      <label class="field"
        ><span
          >${t('Client DB roles')}
          ${help("JSON object: client id (the token's azp) → DB role, for clients whose tokens carry no role claim. Scoped to this issuer, because azp is unique only within an issuer; each role must match the DB roles patterns.")}</span
        ><textarea
          class="list"
          rows="3"
          .value=${f.client_db_roles}
          @input=${this._set('client_db_roles')}
          data-testid="issuers-client-db-roles"
        ></textarea>
      </label>
      <h5 class="wide form-section">
        ${t('Trusted enforcement points')}
        ${help('By default a token may only ask about its own subject. A policy enforcement point (an API gateway, a backend asking on behalf of its users) may assert another subject in the request body — listed here, per client and store (ADR 0014).')}
      </h5>
      <label class="field wide"
        ><span
          >${t('PEP clients')}
          ${help('JSON object: client id (azp) → store patterns, e.g. {"api-gateway": ["docs", "tenant_a_.*"]}. These clients may assert a request-body subject (and send what-if tuples) in those stores only — each pattern must lie within the scope above.')}</span
        ><textarea
          class="list"
          rows="3"
          .value=${f.pep_clients}
          @input=${this._set('pep_clients')}
          data-testid="issuers-pep-clients"
        ></textarea>
      </label>
      <div class="actions wide">
        <button class="sm" ?disabled=${this.busy} data-testid="issuers-save">${t('Save binding')}</button>
        <button
          type="button"
          class="sm"
          ?disabled=${this.busy}
          @click=${() => (this.form = null)}
          data-testid="issuers-cancel"
        >
          ${t('Cancel')}
        </button>
      </div>
    </form>`;
  }

  _effective() {
    const eff = this.d?.effective;
    if (!eff?.url) return nothing;
    const db = this.d.revision;
    return html`<section class="card" data-testid="issuers-effective">
      <h3>
        ${t('In force')}
        ${help('What the pgauthzd instance the console can reach applies right now: every issuer it trusts (its environment), whether the bindings in force come from the environment or from a row here, and the revision it applied. Other instances follow the same rows.')}
      </h3>
      ${
        eff.available
          ? html`<p class="help">
                <span class="mono">${eff.url}</span> · ${t('source')}
                <span class="mono">${eff.source}</span> · ${t('revision')}
                <span class="mono" data-testid="issuers-revision">${eff.revision}</span>
                ${
                  eff.via === 'admin-api'
                    ? html` ·
                      ${t('over the admin API as {who}', { who: eff.credential === 'token' ? t('you (your own token: its scope decides)') : t('the console (its client certificate)') })}`
                    : nothing
                }
                ${
                  eff.revision === db
                    ? html`<span class="badge ok">${t('applied')}</span>`
                    : html`<span class="badge warn">${t('database is at {n}', { n: db })}</span>`
                }
              </p>
              <div class="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>${t('Issuer')}</th>
                      <th>${t('Audience')}</th>
                      <th>${t('Bindings')}</th>
                      <th>${t('Stores')}</th>
                      <th>${t('DB roles')}</th>
                      <th>${t('PEP clients')}</th>
                      <th>${t('Admin')}</th>
                    </tr>
                  </thead>
                  <tbody>
                    ${(eff.issuers ?? []).map(
                      (i) =>
                        html`<tr data-testid="issuers-effective-row" data-issuer=${i.issuer}>
                          <td class="mono">${i.issuer}</td>
                          <td class="mono">${i.audience}</td>
                          <td>
                            <span class="badge ${i.binding_source === 'db' ? 'accent' : ''}"
                              >${i.binding_source}</span
                            >
                            ${i.enabled ? nothing : html`<span class="badge deny">${t('disabled')}</span>`}
                          </td>
                          <td class="mono">
                            ${i.stores?.length ? i.stores.join(', ') : html`<span class="muted">${t('any')}</span>`}
                          </td>
                          <td class="mono">
                            ${i.db_roles?.length ? i.db_roles.join(', ') : html`<span class="muted">${t('any')}</span>`}
                          </td>
                          <td class="mono">
                            ${Object.keys(i.pep_clients ?? {}).join(', ') || html`<span class="muted">—</span>`}
                          </td>
                          <td class="mono">
                            ${
                              i.admin?.length
                                ? i.admin
                                    .map((r) =>
                                      r.decide
                                        ? `→ ${r.decide.store} (${r.decide.subject_type ?? 'user'}:${r.decide.subject_claim ?? 'preferred_username'})`
                                        : [
                                            r.scope ?? 'issuer',
                                            ...(r.capabilities ?? []),
                                            ...(r.stores ?? []),
                                          ].join(' · '),
                                    )
                                    .join('; ')
                                : html`<span class="muted">—</span>`
                            }
                          </td>
                        </tr>`,
                    )}
                  </tbody>
                </table>
              </div>`
          : html`<p class="help">
              <span class="badge deny">${t('unreachable')}</span>
              <span class="mono">${eff.url}</span> ${eff.error}
            </p>`
      }
    </section>`;
  }

  _bindings() {
    const d = this.d;
    const eff = d.effective;
    const inForce = (issuer) => {
      if (!eff?.available) return null;
      const i = (eff.issuers ?? []).find((x) => x.issuer === issuer);
      if (!i)
        return html`<span class="badge deny" title=${t('no instance trusts this issuer: the row is ignored')}
          >${t('untrusted')}</span
        >`;
      if (i.binding_source === 'db') return html`<span class="badge ok">${t('applied')}</span>`;
      return html`<span
        class="badge warn"
        title=${t('the instance kept its environment bindings: the row was rejected (it must narrow, not widen) or is not applied yet')}
        >${t('not applied')}</span
      >`;
    };
    return html`<section class="card">
      <h3>
        ${t('Bindings')}
        ${help('One row per issuer whose bindings are managed here. Everything an issuer not listed may do comes from the environment.')}
      </h3>
      ${this.saved ? html`<p class="help" data-testid="issuers-saved">${this.saved}</p>` : nothing}
      ${
        d.bindings.length
          ? html`<div class="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>${t('Issuer')}</th>
                    <th>${t('Stores')}</th>
                    <th>${t('DB roles')}</th>
                    <th>${t('State')}</th>
                    <th>${t('Description')}</th>
                    <th>${t('Changed')}</th>
                    <th>${t('Created')}</th>
                    <th></th>
                  </tr>
                </thead>
                <tbody>
                  ${d.bindings.map(
                    (b) =>
                      html`<tr data-testid="issuers-row" data-issuer=${b.issuer}>
                        <td class="mono">
                          ${b.issuer}
                          ${b.alias ? html` <span class="badge accent mono" title=${t('alias: stands for the issuer URL in the admin API, pgauthzctl and sign-in links')}>${b.alias}</span>` : nothing}
                          ${b.store_group ? html` <span class="badge muted" title=${t('a group issuer: reaches the stores of this group')}>${b.store_group}</span>` : nothing}
                          ${b.jwks_url ? html` <span class="badge ok" title=${b.jwks_url}>${t('own anchor')}</span>` : nothing}
                          ${b.dpop ? html` <span class="badge muted" title=${t('sender-constrained tokens (DPoP) asked for by this binding')} data-testid="issuers-dpop-badge">DPoP ${t(b.dpop)}</span>` : nothing}
                          ${d.signin?.[b.issuer]?.enabled ? html` <span class="badge muted" title=${t('a button on the sign-in page')}>${t('sign-in')}</span>` : nothing}${d.signin?.[b.issuer]?.auto_login ? html` <span class="badge muted" title=${t('signs visitors in automatically')}>${t('auto')}</span>` : nothing}
                        </td>
                        <td class="mono">
                          ${b.stores.length ? b.stores.join(', ') : html`<span class="muted">${b.store_group ? t('no stores in the group yet') : t('as the environment')}</span>`}
                        </td>
                        <td class="mono">
                          ${b.db_roles.length ? b.db_roles.join(', ') : html`<span class="muted">${t('any')}</span>`}
                        </td>
                        <td>
                          ${b.enabled ? html`<span class="badge ok">${t('enabled')}</span>` : html`<span class="badge deny">${t('disabled')}</span>`}
                          ${inForce(b.issuer)}
                        </td>
                        <td>${b.description}</td>
                        <td class="muted">
                          ${fmtTime(b.updated_at)} · <span class="mono">${b.updated_by}</span>
                        </td>
                        <td class="muted">
                          ${fmtTime(b.created_at)} · <span class="mono">${b.created_by}</span>
                        </td>
                        <td class="actions">
                          <button
                            class="sm"
                            ?disabled=${this.busy}
                            @click=${() => this._edit(b)}
                            data-testid="issuers-edit"
                          >
                            ${t('Edit')}
                          </button>
                          ${
                            this.confirming === b.issuer
                              ? html`<button
                                    class="sm danger"
                                    ?disabled=${this.busy}
                                    @click=${() => this._delete(b.issuer, b.store_group ?? '')}
                                    data-testid="issuers-confirm-delete"
                                  >
                                    ${t('Really remove')}
                                  </button>
                                  <button class="sm" @click=${() => (this.confirming = '')}>
                                    ${t('Keep')}
                                  </button>`
                              : html`<button
                                  class="sm danger"
                                  ?disabled=${this.busy}
                                  @click=${() => (this.confirming = b.issuer)}
                                  data-testid="issuers-delete"
                                >
                                  ${t('Remove')}
                                </button>`
                          }
                        </td>
                      </tr>`,
                  )}
                </tbody>
              </table>
            </div>`
          : html`<p class="muted" data-testid="issuers-empty">
              ${t('No bindings yet: every issuer is bound as its environment says.')}
            </p>`
      }
      ${
        this.form
          ? nothing
          : html`<div class="actions">
              <button
                class="sm"
                @click=${() => ((this.saved = ''), (this.form = this._blank()))}
                data-testid="issuers-new"
              >
                ${t('New binding')}
              </button>
            </div>`
      }
    </section>`;
  }

  _audit() {
    const a = this.audit?.rows ?? [];
    const bindings = this.d?.bindings ?? [];
    return html`<section class="card" data-testid="issuers-audit">
      <h3>
        ${t('History')}
        ${help("Every change to the bindings (authz.issuer_bindings_audit), newest first: the row as it was after the change, or before a removal. A store group's issuer admins see the rows written while an issuer belonged to their group.")}
        ${
          bindings.length
            ? html`<select
                class="mono"
                .value=${this.auditIssuer ?? ''}
                @change=${(e) => {
                  this.auditIssuer = e.target.value;
                  void this._goto(1, true);
                }}
                data-testid="issuers-audit-issuer"
              >
                ${this.d?.platform ? html`<option value="">${t('every issuer')}</option>` : nothing}
                ${bindings.map((b) => html`<option value=${b.issuer} ?selected=${b.issuer === this.auditIssuer}>${b.alias ? `${b.alias} = ${b.issuer}` : b.issuer}</option>`)}
              </select>`
            : nothing
        }
      </h3>
      ${this._pager()} ${a.length ? nothing : html`<p class="muted">${t('No changes recorded yet.')}</p>`}
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>${t('When')}</th>
              <th>${t('Who')}</th>
              <th>${t('Change')}</th>
              <th>${t('Issuer')}</th>
              <th>${t('Stores')}</th>
              <th>${t('State')}</th>
            </tr>
          </thead>
          <tbody>
            ${a.map(
              (r) =>
                html`<tr data-testid="issuers-audit-row">
                  <td class="muted">${fmtTime(r.performed_at)}</td>
                  <td class="mono">${r.performed_by}</td>
                  <td>
                    <span
                      class="badge ${r.action === 'DELETE' ? 'deny' : r.action === 'INSERT' ? 'ok' : 'accent'}"
                      >${r.action}</span
                    >
                  </td>
                  <td class="mono">${r.issuer}</td>
                  <td class="mono">${r.stores?.join(', ')}</td>
                  <td>${r.enabled === false ? t('disabled') : r.enabled === true ? t('enabled') : ''}</td>
                </tr>`,
            )}
          </tbody>
        </table>
      </div>
    </section>`;
  }

  render() {
    if (!this.d) return html`${this.error ? errorBox(this.error) : loading()}`;
    return html`
      ${this.error ? errorBox(this.error) : nothing}
      <div class="toolbar">
        <button class="sm" ?disabled=${this.busy} data-testid="issuers-refresh" @click=${() => this._load()}>
          ↻ ${t('Refresh')}
        </button>
      </div>
      <p class="help">
        ${t("Which identity providers the instances trust is their configuration (JWT_ISSUERS: issuer, audience, keys). What a trusted issuer's tokens may do here — the stores they reach, the DB roles they may claim, which clients may assert subjects, whether they are accepted at all — is decided here, for every instance running ISSUERS_SOURCE=env+db, without a restart. A row can narrow an issuer's reach, never widen it or add trust.")}
      </p>
      ${this._effective()} ${this._bindings()} ${this.form ? this._form() : nothing} ${this._audit()}
    `;
  }
}
customElements.define('pgc-issuers', PgcIssuers);

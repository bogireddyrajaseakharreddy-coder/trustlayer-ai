import { LightningElement } from 'lwc';
import { ShowToastEvent } from 'lightning/platformShowToastEvent';
import getOverview from '@salesforce/apex/TrustLayerConsoleController.getOverview';
import decide from '@salesforce/apex/TrustLayerConsoleController.decide';

const GOOD = ['ALLOW', 'EXECUTED', 'APPROVED', 'AUTHORISED', 'CONSUMED'];
const BAD = ['DENY', 'DENIED', 'REJECTED', 'EXECUTION_FAILED', 'EXPIRED', 'STALE_APPROVAL'];

const FILTERS = [
    { key: 'all', label: 'All', stat: 'total', dot: 'dot dot-indigo' },
    { key: 'allowed', label: 'Allowed', stat: 'allowed', dot: 'dot dot-green' },
    { key: 'denied', label: 'Denied', stat: 'denied', dot: 'dot dot-red' },
    { key: 'pending', label: 'Pending', stat: 'awaiting_approval', dot: 'dot dot-amber' },
    { key: 'executed', label: 'Executed', stat: 'executed', dot: 'dot dot-teal' }
];

export default class TrustLayerConsole extends LightningElement {
    stats = {};
    actions = [];
    approvals = [];
    error;
    loading = false;
    loaded = false;
    lastUpdated;
    reasons = {};
    filter = 'all';
    search = '';
    selected;

    connectedCallback() {
        this.refresh();
    }

    // ---------- header ----------
    get connected() {
        return this.loaded && !this.error;
    }

    get statusLabel() {
        if (this.loading && !this.loaded) return 'Connecting…';
        return this.connected ? 'Live' : 'Offline';
    }

    get statusClass() {
        return 'status ' + (this.connected ? 'status-live' : 'status-off');
    }

    // ---------- filter tabs ----------
    get filterTabs() {
        const s = this.stats || {};
        return FILTERS.map((f) => ({
            ...f,
            count: s[f.stat] || 0,
            cls: 'tab' + (this.filter === f.key ? ' tab-active' : '')
        }));
    }

    get filterTitle() {
        const f = FILTERS.find((x) => x.key === this.filter);
        return f.key === 'all' ? 'All requests' : f.label + ' requests';
    }

    handleFilter(event) {
        this.filter = event.currentTarget.dataset.key;
        this.selected = undefined;
    }

    handleSearch(event) {
        this.search = (event.target.value || '').toLowerCase();
    }

    get isPending() {
        return this.filter === 'pending';
    }

    get rows() {
        let list = this.actions;
        if (this.filter === 'allowed') list = list.filter((r) => r.decision === 'ALLOW');
        else if (this.filter === 'denied') list = list.filter((r) => r.decision === 'DENY');
        else if (this.filter === 'executed') list = list.filter((r) => r.status === 'EXECUTED');
        if (this.search) {
            list = list.filter((r) => (r.tool + ' ' + r.agent + ' ' + r.policy + ' ' + r.id).toLowerCase().includes(this.search));
        }
        return list;
    }

    get hasRows() {
        return this.rows.length > 0;
    }

    get rowCount() {
        return this.rows.length;
    }

    get hasApprovals() {
        return this.approvals.length > 0;
    }

    // ---------- record detail ----------
    handleOpen(event) {
        const id = event.currentTarget.dataset.id;
        this.selected = this.actions.find((r) => r.id === id);
    }

    handleClose() {
        this.selected = undefined;
    }

    get selectedFields() {
        const r = this.selected;
        if (!r) return [];
        return [
            { k: 'Request ID', v: r.id },
            { k: 'Time', v: r.when },
            { k: 'Agent', v: r.agent },
            { k: 'Tool', v: r.tool },
            { k: 'Resource', v: r.resource },
            { k: 'Destination', v: r.destination },
            { k: 'Data labels', v: r.labels },
            { k: 'Matched policy', v: r.policy },
            { k: 'Policy version', v: r.version },
            { k: 'Input (masked)', v: r.summary },
            { k: 'Reason', v: r.reason },
            { k: 'Risk factors', v: r.riskReasons }
        ].filter((f) => f.v !== undefined && f.v !== null && f.v !== '');
    }

    // ---------- data ----------
    async refresh() {
        this.loading = true;
        try {
            const data = JSON.parse(await getOverview());
            this.error = undefined;
            this.stats = data.stats || {};
            this.actions = (data.actions || []).map((a) => this.mapAction(a));
            this.approvals = (data.approvals || []).map((p) => {
                const action = p.action || {};
                const score = Number(action.risk_score) || 0;
                return {
                    id: p.id,
                    tool: action.tool_name,
                    agent: action.agent_id,
                    summary: action.input_summary,
                    reason: action.reason,
                    score,
                    riskClass: 'risk risk-' + this.riskBand(score),
                    expires: this.formatTime(p.expires_at)
                };
            });
            this.loaded = true;
            this.lastUpdated = new Date().toLocaleTimeString();
        } catch (e) {
            this.error = this.message(e);
            this.loaded = true;
        } finally {
            this.loading = false;
        }
    }

    mapAction(a) {
        const score = Number(a.risk_score) || 0;
        return {
            id: a.id,
            when: this.formatTime(a.created_at),
            agent: a.agent_id || '',
            tool: a.tool_name,
            resource: a.resource,
            destination: a.destination,
            labels: this.listText(a.data_labels),
            summary: a.input_summary,
            reason: a.reason,
            riskReasons: this.listText(a.risk_reasons),
            version: a.policy_version,
            decision: a.decision,
            status: (a.status || '').replace(/_/g, ' '),
            rawStatus: a.status,
            decisionClass: 'badge badge-' + this.tone(a.decision),
            statusClass: 'badge badge-soft-' + this.tone(a.status),
            risk: score,
            riskClass: 'risk risk-' + this.riskBand(score),
            policy: a.matched_policy || '—'
        };
    }

    handleReason(event) {
        this.reasons[event.target.dataset.id] = event.target.value;
    }

    async handleDecision(event) {
        const id = event.currentTarget.dataset.id;
        const verdict = event.currentTarget.dataset.verdict;
        const reason = this.reasons[id] || '';
        if (verdict === 'reject' && !reason.trim()) {
            this.toast('Reason needed', 'Type a reason before rejecting.', 'warning');
            return;
        }
        this.loading = true;
        try {
            const result = JSON.parse(await decide({ approvalId: id, verdict, reason }));
            const word = verdict === 'approve' ? 'Approved' : 'Rejected';
            this.toast(word, 'TrustLayer status: ' + result.status, 'success');
            delete this.reasons[id];
            await this.refresh();
        } catch (e) {
            this.toast('TrustLayer error', this.message(e), 'error');
            this.loading = false;
        }
    }

    // ---------- helpers ----------
    listText(value) {
        if (!value) return '';
        let list = value;
        if (typeof value === 'string') {
            try {
                list = JSON.parse(value);
            } catch (e) {
                return value;
            }
        }
        if (!Array.isArray(list)) return String(list);
        return list
            .map((item) => {
                if (item && typeof item === 'object') {
                    const pts = item.points !== undefined ? '+' + item.points + ' ' : '';
                    return pts + (item.detail || item.factor || JSON.stringify(item));
                }
                return String(item);
            })
            .join(' · ');
    }

    tone(value) {
        if (GOOD.includes(value)) return 'good';
        if (BAD.includes(value)) return 'bad';
        return 'wait';
    }

    riskBand(score) {
        if (score >= 60) return 'high';
        if (score >= 30) return 'medium';
        return 'low';
    }

    formatTime(seconds) {
        return seconds ? new Date(seconds * 1000).toLocaleString() : '';
    }

    message(e) {
        if (e && e.body && e.body.message) return e.body.message;
        if (e && e.message) return e.message;
        return 'Unknown error';
    }

    toast(title, message, variant) {
        this.dispatchEvent(new ShowToastEvent({ title, message, variant }));
    }
}

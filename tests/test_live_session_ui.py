import shutil
import subprocess
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]


def test_session_controls_are_not_visible():
    html = (ROOT / "ui/index.html").read_text(encoding="utf-8")
    assert 'onclick="startLiveSession()"' not in html
    assert 'id="session-start"' not in html
    assert 'onclick="disconnectLiveSession()"' not in html
    assert 'onclick="clearCurrentLiveView()"' not in html


def test_duplicate_master_flow_panel_is_removed():
    html = (ROOT / "ui/index.html").read_text(encoding="utf-8")
    assert "Live encrypted traffic metadata" in html
    assert "AMX Master Flow Records" not in html
    assert 'id="inventory-table"' not in html
    assert 'id="general-flow-metrics"' not in html


def test_host_lists_render_without_master_flow_table():
    runtime = shutil.which("node") or shutil.which("jsc")
    if not runtime:
        candidate = Path("/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/Helpers/jsc")
        runtime = str(candidate) if candidate.is_file() else None
    if not runtime:
        pytest.skip("JavaScript runtime not available")
    html = (ROOT / "ui/index.html").read_text(encoding="utf-8")
    render = html[html.index("        function renderInventory("):html.index("        async function decryptFlow(")]
    harness = r'''
        globalThis.print = globalThis.print || console.log;
        class Element {
            constructor() { this.children = []; this.dataset = {}; this.textContent = ''; }
            replaceChildren() { this.children = []; }
            append(...items) { this.children.push(...items); }
            appendChild(item) { this.children.push(item); }
            addEventListener() {}
        }
        const elements = {};
        const byId = id => id === 'inventory-table' ? null : elements[id] ||= new Element();
        const document = {createElement: () => new Element()};
        const displayMath = value => String(value ?? 'Missing');
        const setText = (id, value) => { byId(id).textContent = String(value); };
    ''' + render + r'''
        renderInventory([{ip:'10.0.1.87', detection_status:'NOT_EVALUATED'}], {}, [{src_ip:'10.0.1.87'}], true, true);
        for (const id of ['analysis-host-list', 'chat-host-list', 'precrypt-host-list']) {
            if (byId(id).children.length !== 1 || byId(id).children[0].dataset.ip !== '10.0.1.87') throw Error('host list lost');
        }
        print('PASS');
    '''
    result = subprocess.run([runtime, "-e", harness], capture_output=True, text=True, timeout=10)
    assert result.returncode == 0 and "PASS" in result.stdout, result.stderr + result.stdout


def test_complete_dashboard_script_parses():
    runtime = shutil.which("node") or shutil.which("jsc")
    if not runtime:
        candidate = Path("/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/Helpers/jsc")
        runtime = str(candidate) if candidate.is_file() else None
    if not runtime:
        pytest.skip("JavaScript runtime not available")
    html = (ROOT / "ui/index.html").read_text(encoding="utf-8")
    script = html[html.rindex("    <script>") + len("    <script>"):html.rindex("    </script>")]
    import json
    result = subprocess.run([runtime, "-e", f"new Function({json.dumps(script)});"],
                            capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stderr + result.stdout


def test_session_switch_and_clear_reset_dashboard_state():
    runtime = shutil.which("node") or shutil.which("jsc")
    if not runtime:
        candidate = Path("/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/Helpers/jsc")
        runtime = str(candidate) if candidate.is_file() else None
    if not runtime:
        pytest.skip("JavaScript runtime not available")
    html = (ROOT / "ui/index.html").read_text(encoding="utf-8")
    controls = html[html.index("        function resetLiveView() {"):html.index("        function switchMainTab(")]
    harness = r'''
        globalThis.print = globalThis.print || console.log;
        class Element {
            constructor() { this.children = ['old']; this.textContent = 'old'; this.value = 'token';
                this.classList = {add() {}, remove() {}, contains() { return false; }}; }
            replaceChildren() { this.children = []; }
        }
        const elements = {}, document = {querySelectorAll: () => []};
        const byId = id => ['inventory-table', 'fingerprint-table', 'fingerprint-count', 'fingerprint-findings'].includes(id)
            ? null : elements[id] ||= new Element();
        const setText = (id, value) => byId(id).textContent = String(value);
        let sessionGeneration = 0, inventoryRevision = 0, fingerprintRevision = 0, telemetryRevision = 0, pureLiveRevision = 0;
        let currentIp = 'old', inventoryWindowEnd = 'old', inventorySource = 'old', inventoryMinutes = 15;
        let inventoryHosts = ['old'], liveFlowSampleMode = true, telemetryPending = true;
        let activeLiveSession = {session_id:'old'}, sessionPaused = false, sessionBusy = false;
        const resetIncidentEvidence = () => {}, clearLiveHealth = () => {};
        const crypto = {randomUUID: () => 'new'};
        let calls = [], loads = 0;
        const fetch = async (url, options) => {
            if (options.headers.Authorization || options.headers['Content-Type'] !== 'application/json' || options.headers['X-ETA-Session-Request'] !== '1') throw Error('session request is not token-free JSON');
            calls.push(url); return {ok:true,json:async () => ({session_id:'new',started_at:'now',scope:{source_cidr:'10.0.1.87/32',destination_ip:'10.115.202.205',destination_port:443},record_count:0})}; };
        const loadInventory = async () => { loads++; }, loadPureLive = async () => { loads++; };
    ''' + controls + r'''
        (async () => {
            await startLiveSession();
            if (calls.length !== 2 || !calls[0].includes('/old/stop') || !calls[1].includes('/new/start')) throw Error('switch sequence');
            if (activeLiveSession.session_id !== 'new' || sessionPaused || loads !== 2) throw Error('new session not loaded');
            if (byId('pure-live-table').children.length || byId('pure-live-count').textContent !== '0' || currentIp !== null) throw Error('stale state retained');
            byId('pure-live-table').children.push('later row');
            clearCurrentLiveView();
            if (byId('pure-live-table').children.length || !sessionPaused || activeLiveSession.session_id !== 'new') throw Error('clear failed');
            if (calls.length !== 2) throw Error('clear wrote to server');
            print('PASS');
        })().catch(error => { print('FAIL ' + error); });
    '''
    result = subprocess.run([runtime, "-e", harness], capture_output=True, text=True, timeout=10)
    assert result.returncode == 0 and "PASS" in result.stdout and "FAIL" not in result.stdout, result.stderr + result.stdout


def test_old_poll_cannot_overwrite_session_view():
    runtime = shutil.which("node") or shutil.which("jsc")
    if not runtime:
        candidate = Path("/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/Helpers/jsc")
        runtime = str(candidate) if candidate.is_file() else None
    if not runtime:
        pytest.skip("JavaScript runtime not available")
    html = (ROOT / "ui/index.html").read_text(encoding="utf-8")
    panel = html[html.index("        let pureLiveRevision = 0;"):html.index("        setInterval(() => {")]
    harness = r'''
        globalThis.print = globalThis.print || console.log;
        class Element {
            constructor() { this.children = []; this.textContent = ''; }
            appendChild(value) { this.children.push(value); }
            replaceChildren() { this.children = []; }
        }
        const elements = {}, document = {createElement: () => new Element()};
        const byId = id => elements[id] ||= new Element();
        const display = value => value == null ? 'Missing' : String(value);
        const setText = (id, value) => byId(id).textContent = String(value);
        const addCell = (row, value) => {const cell = new Element(); cell.textContent = display(value); row.appendChild(cell);};
        let activeLiveSession = {session_id:'old'}, sessionPaused = false;
        let pending = [];
        const apiFetch = url => new Promise(resolve => pending.push({url, resolve}));
    ''' + panel + r'''
        (async () => {
            const oldRequest = loadPureLive();
            activeLiveSession = {session_id:'new'};
            const newRequest = loadPureLive();
            pending[1].resolve({session_id:'new',status:'unverified',flows:[{src_ip:'NEW',src_port:1}],health:null});
            await newRequest;
            pending[0].resolve({session_id:'old',status:'available',flows:[{src_ip:'OLD'}],health:null});
            await oldRequest;
            if (byId('pure-live-table').children.length !== 1 || !byId('pure-live-table').children[0].children[1].textContent.includes('NEW')) throw Error('new row lost or old row rendered');
            if (!byId('pure-live-status').textContent.includes('unverified')) throw Error('wrong status');
            if (!pending[0].url.includes('live_session_id=old') || !pending[1].url.includes('live_session_id=new')) throw Error('unscoped poll');
            print('PASS');
        })().catch(error => { print('FAIL ' + error); });
    '''
    result = subprocess.run([runtime, "-e", harness], capture_output=True, text=True, timeout=10)
    assert result.returncode == 0 and "PASS" in result.stdout and "FAIL" not in result.stdout, result.stderr + result.stdout

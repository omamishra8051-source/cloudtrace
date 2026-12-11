import React, { useEffect, useMemo, useState } from 'react'
import { createRoot } from 'react-dom/client'
import './styles.css'

const API = import.meta.env.VITE_API_URL || 'http://127.0.0.1:8000'
const LOSS_LEVELS = [0, 0.1, 0.25, 0.5, 0.75]

async function request(path, options = {}) {
  const response = await fetch(`${API}${path}`, options)
  const payload = await response.json()
  if (!response.ok) throw new Error(payload.detail || 'Request failed')
  return payload
}

function Metric({ label, value, tone = '' }) {
  return <div className={`metric ${tone}`}><span>{label}</span><strong>{value}</strong></div>
}

function App() {
  const [mode, setMode] = useState('single')
  const [seed, setSeed] = useState(42)
  const [loss, setLoss] = useState(0)
  const [lossMode, setLossMode] = useState('random')
  const [lossSource, setLossSource] = useState('cloudtrail')
  const [lossSeed, setLossSeed] = useState(1)
  const [lossMinutes, setLossMinutes] = useState(20)
  const [backgroundEvents, setBackgroundEvents] = useState(300)
  const [batchSeeds, setBatchSeeds] = useState(5)
  const [repetitions, setRepetitions] = useState(1)
  const [batchStart, setBatchStart] = useState(1)
  const [batchLosses, setBatchLosses] = useState([0, 0.25])
  const [run, setRun] = useState(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  const batchCells = batchSeeds * repetitions * batchLosses.length
  const batchRows = batchCells * 11

  useEffect(() => {
    if (!run || ['completed', 'failed'].includes(run.status)) return undefined
    const timer = setInterval(async () => {
      try { setRun(await request(`/api/runs/${run.run_id}`)) } catch (err) { setError(err.message) }
    }, 800)
    return () => clearInterval(timer)
  }, [run])

  const result = run?.result
  const timeline = result?.reconstruction?.steps || []
  const gaps = result?.gaps?.findings || []
  const unresolved = result?.reconstruction?.unresolved || []
  const integrityOk = result?.integrity?.ok

  async function startSingle() {
    setBusy(true); setError(''); setRun(null)
    try {
      const payload = { seed: Number(seed), background_events: Number(backgroundEvents), loss_fraction: Number(loss), loss_mode: lossMode, loss_source: lossSource || null, loss_seed: Number(lossSeed), loss_minutes: Number(lossMinutes) }
      setRun(await request('/api/runs', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(payload) }))
    } catch (err) { setError(err.message) }
    finally { setBusy(false) }
  }

  async function uploadLogs(event) {
    const file = event.target.files?.[0]
    if (!file) return
    setBusy(true); setError(''); setRun(null)
    try {
      const body = new FormData(); body.append('file', file)
      setRun(await request('/api/uploads', { method: 'POST', body }))
    } catch (err) { setError(err.message) }
    finally { setBusy(false) }
  }

  async function startBatch() {
    setBusy(true); setError(''); setRun(null)
    try {
      const payload = { start_seed: Number(batchStart), seed_count: Number(batchSeeds), repetitions: Number(repetitions), loss_levels: batchLosses.map(Number), loss_source: lossSource || null }
      setRun(await request('/api/batches', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(payload) }))
    } catch (err) { setError(err.message) }
    finally { setBusy(false) }
  }

  function toggleLoss(level) {
    setBatchLosses(current => current.includes(level) ? current.filter(item => item !== level) : [...current, level].sort((a,b) => a-b))
  }

  return <div className="app-shell">
    <header className="topbar">
      <div className="brand-mark">CT</div>
      <div><p className="eyebrow">LOCAL EVIDENCE LAB</p><h1>CloudTrace</h1></div>
      <div className="topbar-spacer" />
      <span className="status-dot" /> <span className="status-label">Local-only mode</span>
    </header>

    <main className="layout">
      <aside className="sidebar">
        <p className="section-label">WORKSPACE</p>
        <button className={mode === 'single' ? 'nav-btn active' : 'nav-btn'} onClick={() => setMode('single')}>◈ <span>Incident demo</span></button>
        <button className={mode === 'batch' ? 'nav-btn active' : 'nav-btn'} onClick={() => setMode('batch')}>▦ <span>Batch experiment</span></button>
        <div className="side-note"><strong>Prototype scope</strong><p>Generated AWS-shaped logs, controlled evidence loss, integrity verification, gap analysis, and attack reconstruction.</p></div>
      </aside>

      <section className="content">
        <div className="page-heading"><div><p className="eyebrow">CLOUD LOG FORENSICS</p><h2>{mode === 'single' ? 'Incident demo' : 'Batch experiment lab'}</h2><p className="lede">{mode === 'single' ? 'Run one reproducible investigation and inspect what survived the evidence gap.' : 'Measure reconstruction quality across seeds and evidence-loss conditions.'}</p></div></div>

        {mode === 'single' ? <section className="card controls-card">
          <div className="card-header"><div><p className="eyebrow">RUN CONFIGURATION</p><h3>Single investigation</h3></div><span className="pill">DETERMINISTIC</span></div>
          <div className="form-grid">
            <label>Input source<select value="generated" disabled><option value="generated">Generated AWS-shaped logs</option></select></label>
            <label>Generator seed<input type="number" value={seed} onChange={e => setSeed(e.target.value)} /></label>
            <label>Background events<input type="number" value={backgroundEvents} onChange={e => setBackgroundEvents(e.target.value)} /></label>
            <label>Loss mode<select value={lossMode} onChange={e => setLossMode(e.target.value)}><option value="random">Random event loss</option><option value="silent">Silent interval</option></select></label>
            {lossMode === 'random' ? <label>Loss level<select value={loss} onChange={e => setLoss(Number(e.target.value))}>{LOSS_LEVELS.map(level => <option key={level} value={level}>{level * 100}%</option>)}</select></label> : <label>Silent minutes<input type="number" value={lossMinutes} onChange={e => setLossMinutes(e.target.value)} /></label>}
            <label>Loss source<select value={lossSource} onChange={e => setLossSource(e.target.value)}><option value="cloudtrail">CloudTrail</option><option value="config">Config</option><option value="s3_access">S3 access</option><option value="vpc_flow">VPC Flow</option><option value="">All sources</option></select></label>
            <label>Loss seed<input type="number" value={lossSeed} onChange={e => setLossSeed(e.target.value)} /></label>
          </div>
          <div className="action-row"><button className="primary-btn" onClick={startSingle} disabled={busy}>▶ {busy ? 'Starting…' : 'Run generated investigation'}</button><label className="upload-btn">↥ Upload JSONL<input type="file" accept=".jsonl" onChange={uploadLogs} /></label></div>
        </section> : <section className="card controls-card">
          <div className="card-header"><div><p className="eyebrow">EXPERIMENT MATRIX</p><h3>Batch settings</h3></div><span className="pill">REPRODUCIBLE</span></div>
          <div className="form-grid"><label>First generator seed<input type="number" value={batchStart} onChange={e => setBatchStart(e.target.value)} /></label><label>Number of seeds<input type="number" min="1" value={batchSeeds} onChange={e => setBatchSeeds(e.target.value)} /></label><label>Repetitions<input type="number" min="1" value={repetitions} onChange={e => setRepetitions(e.target.value)} /></label><label>Loss source<select value={lossSource} onChange={e => setLossSource(e.target.value)}><option value="cloudtrail">CloudTrail</option><option value="">All sources</option></select></label></div>
          <div className="loss-picker"><span>Loss levels</span>{LOSS_LEVELS.map(level => <button key={level} className={batchLosses.includes(level) ? 'loss-chip selected' : 'loss-chip'} onClick={() => toggleLoss(level)}>{level * 100}%</button>)}</div>
          <div className="batch-estimate"><strong>{batchCells} experiment cells</strong><span>× 11 scenarios = approximately {batchRows} result rows</span></div>
          <div className="action-row"><button className="primary-btn" onClick={startBatch} disabled={busy || !batchLosses.length}>▶ {busy ? 'Starting…' : 'Start batch experiment'}</button></div>
        </section>}

        {error && <div className="error-banner">{error}</div>}
        {run && <section className="run-section">
          <div className="run-header"><div><p className="eyebrow">RUN {run.run_id}</p><h3>{run.message || 'Queued'}</h3></div><span className={`run-status ${run.status}`}>{run.status}</span></div>
          <div className="progress-track"><div style={{width: `${run.progress || 0}%`}} /></div><p className="progress-caption">{run.progress || 0}% complete</p>
          {run.status === 'completed' && run.kind === 'single' && result && <>
            <div className="metrics"><Metric label="Events analyzed" value={result.pipeline.event_count} /><Metric label="Integrity" value={integrityOk ? 'VERIFIED' : 'FAILED'} tone={integrityOk ? 'good' : 'bad'} /><Metric label="Gap findings" value={result.pipeline.gap_count} /><Metric label="Unresolved" value={result.pipeline.unresolved_count} /></div>
            <div className="result-grid"><div className="card result-card"><div className="card-header"><div><p className="eyebrow">RECONSTRUCTION</p><h3>Incident timeline</h3></div></div><div className="identity"><span>Suspected actor</span><strong>{result.reconstruction.suspect_actor || 'Not identified'}</strong><span>Source IP</span><strong>{result.reconstruction.suspect_ip || 'Not identified'}</strong></div><div className="timeline">{timeline.map((step, index) => <div className="timeline-row" key={`${step.name}-${index}`}><div className="timeline-marker" /><div className="timeline-main"><div><strong>{step.name}</strong><span className={`category ${step.category.toLowerCase()}`}>{step.category}</span></div><small>{step.time_start} · {step.technique}</small></div><strong className="confidence">{step.confidence.toFixed(2)}</strong></div>)}</div></div><div className="card result-card"><div className="card-header"><div><p className="eyebrow">EVIDENCE REVIEW</p><h3>Gaps and blind intervals</h3></div></div>{gaps.length ? gaps.map((finding, index) => <div className="finding" key={index}><strong>{finding.gap.source} · {finding.classification}</strong><small>{finding.gap.start} → {finding.gap.end}</small><p>{finding.reasons.join('; ')}</p></div>) : <div className="empty-state">No evidence gaps detected.</div>}{unresolved.length > 0 && <div className="unresolved-box"><strong>{unresolved.length} unresolved interval{unresolved.length > 1 ? 's' : ''}</strong><p>Activity during this interval cannot be confirmed or ruled out from surviving evidence.</p></div>}</div></div>
          </>}
          {run.status === 'completed' && run.kind === 'batch' && <div className="card batch-complete"><h3>Batch complete</h3><p>{run.batch_summary?.rows} result rows written to the local run directory.</p><p className="muted">The next UI slice will add aggregate charts and run comparison.</p></div>}
          {run.status === 'failed' && <div className="error-banner">{run.error}</div>}
        </section>}
      </section>
    </main>
  </div>
}

createRoot(document.getElementById('root')).render(<App />)

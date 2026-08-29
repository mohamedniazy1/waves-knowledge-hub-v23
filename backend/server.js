const express = require('express');
const path = require('path');
const fs = require('fs');
const { Pool } = require('pg');
require('dotenv').config({ path: path.join(__dirname, '.env') });

const app = express();
const port = process.env.PORT || 3000;
const pool = new Pool({ connectionString: process.env.DATABASE_URL });

app.use(express.json({ limit: '10mb' }));
app.use(express.static(path.join(__dirname, '../frontend')));

const MODULES = ['articles','b2bCases','disputes','refunds','partners','yachts','tasks','notifications','auditLogs'];

app.get('/api/health', async (req,res)=>{
  try { await pool.query('SELECT 1'); res.json({ok:true,database:'postgresql'}); }
  catch(e){ res.status(503).json({ok:false,error:e.message}); }
});

app.get('/api/state', async (req,res)=>{
  try {
    const { rows } = await pool.query('SELECT module, record_id, payload FROM app_records ORDER BY updated_at DESC');
    const state = { theme:'light' };
    for (const m of MODULES) state[m] = [];
    for (const r of rows) {
      if (!state[r.module]) state[r.module] = [];
      state[r.module].push(r.payload);
    }
    const hasData = rows.length > 0;
    res.json({hasData,state});
  } catch(e) { res.status(500).json({error:e.message}); }
});

app.post('/api/state', async (req,res)=>{
  const incoming = req.body || {};
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    for (const module of MODULES) {
      if (!Array.isArray(incoming[module])) continue;
      await client.query('DELETE FROM app_records WHERE module=$1',[module]);
      for (const payload of incoming[module]) {
        const id = String(payload.id || `${module}-${Date.now()}-${Math.random().toString(36).slice(2,7)}`);
        await client.query(`INSERT INTO app_records(module,record_id,payload) VALUES($1,$2,$3::jsonb)`,[module,id,JSON.stringify(payload)]);
      }
    }
    await client.query('INSERT INTO app_settings(key,value) VALUES($1,$2::jsonb) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value',['theme',JSON.stringify(incoming.theme || 'light')]);
    await client.query('COMMIT');
    res.json({ok:true,savedAt:new Date().toISOString()});
  } catch(e){ await client.query('ROLLBACK'); res.status(500).json({ok:false,error:e.message}); }
  finally { client.release(); }
});

app.get('/{*splat}', (req,res)=>res.sendFile(path.join(__dirname,'../frontend/index.html')));
async function start() {
  try {
    const schemaPath = path.join(__dirname, '../db/schema.sql');

if (fs.existsSync(schemaPath)) {
  await pool.query(fs.readFileSync(schemaPath, 'utf8'));
}

    app.listen(port, () =>
      console.log(`Waves Knowledge Hub V23 running on http://localhost:${port}`)
    );
  } catch (error) {
    console.error('Failed to initialize database:', error);
    process.exit(1);
  }
}

start();
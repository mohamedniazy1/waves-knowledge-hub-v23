CREATE TABLE IF NOT EXISTS app_records (
  module TEXT NOT NULL,
  record_id TEXT NOT NULL,
  payload JSONB NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (module, record_id)
);
CREATE INDEX IF NOT EXISTS idx_app_records_module ON app_records(module);
CREATE INDEX IF NOT EXISTS idx_app_records_payload ON app_records USING GIN(payload);

CREATE TABLE IF NOT EXISTS app_settings (
  key TEXT PRIMARY KEY,
  value JSONB NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

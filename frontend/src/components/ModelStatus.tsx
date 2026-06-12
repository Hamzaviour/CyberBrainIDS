interface ModelInfo {
  ensemble?: boolean
  random_forest?: boolean
  xgboost?: boolean
  datasets?: string[]
  nsl_features?: number
  cicids_features?: number
}

interface Props {
  models: ModelInfo
}

export function ModelStatus({ models }: Props) {
  if (!models.ensemble) return null

  return (
    <div className="panel p-4">
      <h3 className="text-xs font-semibold uppercase mb-3 tracking-wider" style={{ color: 'var(--text-secondary)' }}>
        ML Ensemble
      </h3>
      <div className="space-y-2">
        <div className="flex justify-between text-sm">
          <span style={{ color: 'var(--text-secondary)' }}>Random Forest</span>
          <span style={{ color: models.random_forest ? 'var(--success)' : 'var(--danger)' }}>
            {models.random_forest ? `NSL-KDD (${models.nsl_features ?? '?'} feat)` : '✗'}
          </span>
        </div>
        <div className="flex justify-between text-sm">
          <span style={{ color: 'var(--text-secondary)' }}>XGBoost</span>
          <span style={{ color: models.xgboost ? 'var(--success)' : 'var(--danger)' }}>
            {models.xgboost ? `CICIDS2017 (${models.cicids_features ?? '?'} feat)` : '✗'}
          </span>
        </div>
        <p className="text-xs pt-2 border-t" style={{ color: 'var(--text-secondary)', borderColor: 'var(--border)' }}>
          Hybrid scoring: P(anomaly) = avg(RF, XGBoost)
        </p>
      </div>
    </div>
  )
}

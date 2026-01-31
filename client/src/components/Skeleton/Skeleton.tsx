import './Skeleton.css';

export function ResultSkeleton() {
  return (
    <div className="result-skeleton">
      {/* Verdict Hero Skeleton */}
      <div className="skeleton-hero">
        <div className="skeleton-icon shimmer" />
        <div className="skeleton-verdict-content">
          <div className="skeleton-line large shimmer" style={{ width: '120px' }} />
          <div className="skeleton-line small shimmer" style={{ width: '100px' }} />
        </div>
        <div className="skeleton-ring shimmer" />
      </div>

      {/* IOC Header Skeleton */}
      <div className="skeleton-header">
        <div className="skeleton-line medium shimmer" style={{ width: '200px' }} />
        <div className="skeleton-badge shimmer" />
      </div>

      {/* Summary Skeleton */}
      <div className="skeleton-summary">
        <div className="skeleton-summary-header">
          <div className="skeleton-dot shimmer" />
          <div className="skeleton-line small shimmer" style={{ width: '80px' }} />
        </div>
        <div className="skeleton-line shimmer" style={{ width: '100%' }} />
        <div className="skeleton-line shimmer" style={{ width: '90%' }} />
        <div className="skeleton-line shimmer" style={{ width: '75%' }} />
      </div>

      {/* Sources Skeleton */}
      <div className="skeleton-sources">
        <div className="skeleton-line small shimmer" style={{ width: '100px' }} />
        <div className="skeleton-source-card shimmer" />
        <div className="skeleton-source-card shimmer" />
      </div>
    </div>
  );
}

export function SourceSkeleton() {
  return (
    <div className="skeleton-source-card shimmer" />
  );
}

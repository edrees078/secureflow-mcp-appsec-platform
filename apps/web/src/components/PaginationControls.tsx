import type { PaginationMeta } from '../api/client.js';

export interface PaginationControlsProps {
  readonly pagination: PaginationMeta;
  readonly isLoading?: boolean | undefined;
  readonly onPageChange: (nextPage: number) => void;
}

export function PaginationControls({
  pagination,
  isLoading = false,
  onPageChange,
}: PaginationControlsProps) {
  const { page, totalPages, total } = pagination;
  const safeTotalPages = Math.max(totalPages, 1);

  return (
    <nav className="sf-pagination" aria-label="Pagination">
      <span className="sf-muted">
        Page {page} of {safeTotalPages} ({total} total)
      </span>
      <div className="sf-pagination-buttons">
        <button
          type="button"
          className="sf-button sf-button-secondary sf-button-sm"
          disabled={isLoading || page <= 1}
          onClick={() => onPageChange(page - 1)}
        >
          Previous
        </button>
        <button
          type="button"
          className="sf-button sf-button-secondary sf-button-sm"
          disabled={isLoading || page >= safeTotalPages}
          onClick={() => onPageChange(page + 1)}
        >
          Next
        </button>
      </div>
    </nav>
  );
}

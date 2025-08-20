;; Blockchain Bureaucratic Safe
;; A blockchain-based solution for securely storing and managing important records with controlled access rights


;; Error Definition Constants
(define-constant error-entry-nonexistent (err u401))
(define-constant error-not-the-custodian (err u406))
(define-constant error-entry-duplicate (err u402))
(define-constant error-invalid-entry-label (err u403))
(define-constant error-invalid-entry-dimensions (err u404))
(define-constant error-supervisor-only (err u407))
(define-constant error-reading-restricted (err u408))
(define-constant error-forbidden-operation (err u405))
(define-constant error-category-validation (err u409))

;; Core Storage Structure
(define-map vault-entries
  { entry-id: uint }
  {
    label: (string-ascii 64),
    custodian: principal,
    byte-count: uint,
    creation-timestamp: uint,
    annotation: (string-ascii 128),
    categories: (list 10 (string-ascii 32))
  }
)

;; Global System Metrics
(define-data-var vault-entry-count uint u0)

;; Platform Management
(define-constant supervisor-address tx-sender)

(define-map entry-access-control
  { entry-id: uint, accessor: principal }
  { permitted: bool }
)

;; ===== Core Management Procedures =====

;; Creates a new entry in the vault with complete information
(define-public (create-vault-entry 
  (label (string-ascii 64)) 
  (byte-count uint) 
  (annotation (string-ascii 128)) 
  (categories (list 10 (string-ascii 32)))
)
  (let
    (
      (entry-id (+ (var-get vault-entry-count) u1))
    )
    ;; Input validation section
    (asserts! (> (len label) u0) error-invalid-entry-label)
    (asserts! (< (len label) u65) error-invalid-entry-label)
    (asserts! (> byte-count u0) error-invalid-entry-dimensions)
    (asserts! (< byte-count u1000000000) error-invalid-entry-dimensions)
    (asserts! (> (len annotation) u0) error-invalid-entry-label)
    (asserts! (< (len annotation) u129) error-invalid-entry-label)
    (asserts! (validate-category-structure categories) error-category-validation)

    ;; Store entry in vault system
    (map-insert vault-entries
      { entry-id: entry-id }
      {
        label: label,
        custodian: tx-sender,
        byte-count: byte-count,
        creation-timestamp: block-height,
        annotation: annotation,
        categories: categories
      }
    )

    ;; Automatically grant access to entry creator
    (map-insert entry-access-control
      { entry-id: entry-id, accessor: tx-sender }
      { permitted: true }
    )

    ;; Increment total entry counter
    (var-set vault-entry-count entry-id)
    (ok entry-id)
  )
)

;; ===== Entry Modification Functions =====

;; Modifies an existing entry with updated information
(define-public (modify-vault-entry 
  (entry-id uint) 
  (new-label (string-ascii 64)) 
  (new-byte-count uint) 
  (new-annotation (string-ascii 128)) 
  (new-categories (list 10 (string-ascii 32)))
)
  (let
    (
      (entry-details (unwrap! (map-get? vault-entries { entry-id: entry-id }) error-entry-nonexistent))
    )
    ;; Authorization and validation checks
    (asserts! (entry-exists entry-id) error-entry-nonexistent)
    (asserts! (is-eq (get custodian entry-details) tx-sender) error-not-the-custodian)
    (asserts! (> (len new-label) u0) error-invalid-entry-label)
    (asserts! (< (len new-label) u65) error-invalid-entry-label)
    (asserts! (> new-byte-count u0) error-invalid-entry-dimensions)
    (asserts! (< new-byte-count u1000000000) error-invalid-entry-dimensions)
    (asserts! (> (len new-annotation) u0) error-invalid-entry-label)
    (asserts! (< (len new-annotation) u129) error-invalid-entry-label)
    (asserts! (validate-category-structure new-categories) error-category-validation)

    ;; Apply updates to the entry
    (map-set vault-entries
      { entry-id: entry-id }
      (merge entry-details { 
        label: new-label, 
        byte-count: new-byte-count, 
        annotation: new-annotation, 
        categories: new-categories 
      })
    )
    (ok true)
  )
)

;; ===== Access Control Functions =====

;; Permits another user to access a specific entry
(define-public (authorize-entry-access (entry-id uint) (accessor principal))
  (let
    (
      (entry-details (unwrap! (map-get? vault-entries { entry-id: entry-id }) error-entry-nonexistent))
    )
    ;; Verify entry existence and authorize permission
    (asserts! (entry-exists entry-id) error-entry-nonexistent)
    (asserts! (is-eq (get custodian entry-details) tx-sender) error-not-the-custodian)

    (ok true)
  )
)

;; Removes access rights from a previously authorized user
(define-public (revoke-access-rights (entry-id uint) (accessor principal))
  (let
    (
      (entry-details (unwrap! (map-get? vault-entries { entry-id: entry-id }) error-entry-nonexistent))
    )
    ;; Verify entry exists and caller is the custodian
    (asserts! (entry-exists entry-id) error-entry-nonexistent)
    (asserts! (is-eq (get custodian entry-details) tx-sender) error-not-the-custodian)
    (asserts! (not (is-eq accessor tx-sender)) error-supervisor-only)

    ;; Delete access permission
    (map-delete entry-access-control { entry-id: entry-id, accessor: accessor })
    (ok true)
  )
)

;; ===== Entry Management Functions =====

;; Eliminates entry from the vault permanently
(define-public (purge-vault-entry (entry-id uint))
  (let
    (
      (entry-details (unwrap! (map-get? vault-entries { entry-id: entry-id }) error-entry-nonexistent))
    )
    ;; Verify custodianship
    (asserts! (entry-exists entry-id) error-entry-nonexistent)
    (asserts! (is-eq (get custodian entry-details) tx-sender) error-not-the-custodian)

    ;; Remove entry from vault
    (map-delete vault-entries { entry-id: entry-id })
    (ok true)
  )
)

;; Attaches additional classification categories to entry
(define-public (append-entry-categories (entry-id uint) (extra-categories (list 10 (string-ascii 32))))
  (let
    (
      (entry-details (unwrap! (map-get? vault-entries { entry-id: entry-id }) error-entry-nonexistent))
      (existing-categories (get categories entry-details))
      (merged-categories (unwrap! (as-max-len? (concat existing-categories extra-categories) u10) error-category-validation))
    )
    ;; Verify entry exists and caller is the custodian
    (asserts! (entry-exists entry-id) error-entry-nonexistent)
    (asserts! (is-eq (get custodian entry-details) tx-sender) error-not-the-custodian)

    ;; Validate new category format
    (asserts! (validate-category-structure extra-categories) error-category-validation)

    ;; Update entry with combined categories
    (map-set vault-entries
      { entry-id: entry-id }
      (merge entry-details { categories: merged-categories })
    )
    (ok merged-categories)
  )
)

;; Reassigns custodianship to another principal
(define-public (reassign-custodianship (entry-id uint) (new-custodian principal))
  (let
    (
      (entry-details (unwrap! (map-get? vault-entries { entry-id: entry-id }) error-entry-nonexistent))
    )
    ;; Verify caller is the current custodian
    (asserts! (entry-exists entry-id) error-entry-nonexistent)
    (asserts! (is-eq (get custodian entry-details) tx-sender) error-not-the-custodian)

    ;; Update custodianship
    (map-set vault-entries
      { entry-id: entry-id }
      (merge entry-details { custodian: new-custodian })
    )
    (ok true)
  )
)

;; ===== Extended System Functions =====

;; Retrieves vault entry metrics and usage information
(define-public (retrieve-entry-metrics (entry-id uint))
  (let
    (
      (entry-details (unwrap! (map-get? vault-entries { entry-id: entry-id }) error-entry-nonexistent))
      (creation-height (get creation-timestamp entry-details))
    )
    ;; Verify entry exists and caller has access
    (asserts! (entry-exists entry-id) error-entry-nonexistent)
    (asserts! 
      (or 
        (is-eq tx-sender (get custodian entry-details))
        (default-to false (get permitted (map-get? entry-access-control { entry-id: entry-id, accessor: tx-sender })))
        (is-eq tx-sender supervisor-address)
      ) 
      error-forbidden-operation
    )

    ;; Return entry metrics
    (ok {
      entry-age: (- block-height creation-height),
      size-in-bytes: (get byte-count entry-details),
      metadata-count: (len (get categories entry-details))
    })
  )
)

;; Marks entry as archived but preserves custodianship records
(define-public (mark-entry-archived (entry-id uint))
  (let
    (
      (entry-details (unwrap! (map-get? vault-entries { entry-id: entry-id }) error-entry-nonexistent))
      (archive-marker "ARCHIVED")
      (existing-categories (get categories entry-details))
      (combined-categories (unwrap! (as-max-len? (append existing-categories archive-marker) u10) error-category-validation))
    )
    ;; Verify entry exists and caller is the custodian
    (asserts! (entry-exists entry-id) error-entry-nonexistent)
    (asserts! (is-eq (get custodian entry-details) tx-sender) error-not-the-custodian)

    ;; Update entry with archive marker
    (map-set vault-entries
      { entry-id: entry-id }
      (merge entry-details { categories: combined-categories })
    )
    (ok true)
  )
)

;; Applies security restriction to entry
(define-public (apply-security-restriction (entry-id uint))
  (let
    (
      (entry-details (unwrap! (map-get? vault-entries { entry-id: entry-id }) error-entry-nonexistent))
      (security-marker "SECURITY-HOLD")
      (existing-categories (get categories entry-details))
    )
    ;; Verify caller is either the custodian or system supervisor
    (asserts! (entry-exists entry-id) error-entry-nonexistent)
    (asserts! 
      (or 
        (is-eq tx-sender supervisor-address)
        (is-eq (get custodian entry-details) tx-sender)
      ) 
      error-supervisor-only
    )

    ;; Add security restriction marker
    (let
      (
        (updated-categories (unwrap! (as-max-len? (append existing-categories security-marker) u10) error-category-validation))
      )
      (map-set vault-entries
        { entry-id: entry-id }
        (merge entry-details { categories: updated-categories })
      )
      (ok true)
    )
  )
)

;; System administrative health check
(define-public (perform-system-diagnostics)
  (begin
    ;; Verify caller is system supervisor
    (asserts! (is-eq tx-sender supervisor-address) error-supervisor-only)

    ;; Return system health status
    (ok {
      total-entries: (var-get vault-entry-count),
      system-operational: true,
      check-timestamp: block-height
    })
  )
)

;; Evaluates entry authenticity and custodianship correctness
(define-public (validate-entry-authenticity (entry-id uint) (presumed-custodian principal))
  (let
    (
      (entry-details (unwrap! (map-get? vault-entries { entry-id: entry-id }) error-entry-nonexistent))
      (actual-custodian (get custodian entry-details))
      (creation-height (get creation-timestamp entry-details))
      (has-permission (default-to 
        false 
        (get permitted 
          (map-get? entry-access-control { entry-id: entry-id, accessor: tx-sender })
        )
      ))
    )
    ;; Validate entry existence and access permissions
    (asserts! (entry-exists entry-id) error-entry-nonexistent)
    (asserts! 
      (or 
        (is-eq tx-sender actual-custodian)
        has-permission
        (is-eq tx-sender supervisor-address)
      ) 
      error-forbidden-operation
    )

    ;; Generate authentication report
    (if (is-eq actual-custodian presumed-custodian)
      ;; Return successful verification with details
      (ok {
        authenticity-confirmed: true,
        current-height: block-height,
        blocks-elapsed: (- block-height creation-height),
        custodian-match: true
      })
      ;; Return custodianship mismatch
      (ok {
        authenticity-confirmed: false,
        current-height: block-height,
        blocks-elapsed: (- block-height creation-height),
        custodian-match: false
      })
    )
  )
)

;; ===== Utility Functions =====

;; Checks if entry exists in vault
(define-private (entry-exists (entry-id uint))
  (is-some (map-get? vault-entries { entry-id: entry-id }))
)

;; Validates category formatting
(define-private (is-valid-category (category (string-ascii 32)))
  (and
    (> (len category) u0)
    (< (len category) u33)
  )
)

;; Ensures all categories meet system requirements
(define-private (validate-category-structure (categories (list 10 (string-ascii 32))))
  (and
    (> (len categories) u0)
    (<= (len categories) u10)
    (is-eq (len (filter is-valid-category categories)) (len categories))
  )
)

;; Retrieves entry size information
(define-private (get-entry-size (entry-id uint))
  (default-to u0
    (get byte-count
      (map-get? vault-entries { entry-id: entry-id })
    )
  )
)

;; Verifies if caller has custodianship rights
(define-private (is-entry-custodian (entry-id uint) (user principal))
  (match (map-get? vault-entries { entry-id: entry-id })
    entry-details (is-eq (get custodian entry-details) user)
    false
  )
)


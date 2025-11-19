;; assay-metadata-guardianship-registry

;; Blockchain-based system for managing encrypted client information with access control

(define-constant contract-deployer tx-sender)

(define-constant ERROR_DEPLOYER_RESTRICTED (err u400))
(define-constant ERROR_ENTRY_MISSING (err u401))
(define-constant ERROR_DUPLICATE_ENTRY (err u402))
(define-constant ERROR_VALIDATION_FAILED (err u403))
(define-constant ERROR_THRESHOLD_BREACH (err u404))
(define-constant ERROR_ACCESS_DENIED (err u405))
(define-constant ERROR_AUTH_MISMATCH (err u406))
(define-constant ERROR_TAG_FORMAT_INVALID (err u407))
(define-constant ERROR_PRIVILEGE_INSUFFICIENT (err u408))

(define-data-var registry-entry-counter uint u0)

(define-map viewer-authorization-map
  { entry-identifier: uint, authorized-viewer: principal }
  { access-granted: bool }
)

(define-map medical-vault-repository
  { entry-identifier: uint }
  {
    subject-reference: (string-ascii 64),
    custodian-principal: principal,
    payload-magnitude: uint,
    inception-height: uint,
    medical-summary: (string-ascii 128),
    metadata-labels: (list 10 (string-ascii 32))
  }
)

(define-private (audit-vault-compliance 
  (entry-identifier uint) 
  (audit-context { audited-count: uint, anomaly-flags: uint, size-ceiling: uint, audit-terminus: uint })
)
  (if (> entry-identifier (get audit-terminus audit-context))
    audit-context
    (let
      (
        (vault-information (map-get? medical-vault-repository { entry-identifier: entry-identifier }))
      )
      (match vault-information
        located-vault
        (let
          (
            (magnitude-value (get payload-magnitude located-vault))
            (inception-time (get inception-height located-vault))
            (irregularity-detected (or 
              (> magnitude-value (get size-ceiling audit-context))
              (< inception-time (- block-height u1000))
              (< (len (get subject-reference located-vault)) u5)
            ))
          )
          { 
            audited-count: (+ (get audited-count audit-context) u1),
            anomaly-flags: (if irregularity-detected 
              (+ (get anomaly-flags audit-context) u1)
              (get anomaly-flags audit-context)),
            size-ceiling: (get size-ceiling audit-context),
            audit-terminus: (get audit-terminus audit-context)
          }
        )
        { 
          audited-count: (+ (get audited-count audit-context) u1),
          anomaly-flags: (+ (get anomaly-flags audit-context) u1),
          size-ceiling: (get size-ceiling audit-context),
          audit-terminus: (get audit-terminus audit-context)
        }
      )
    )
  )
)

(define-public (grant-time-bound-authorization 
  (entry-identifier uint)
  (beneficiary-principal principal)
  (authorization-span uint)
  (privilege-tier uint)
)
  (let
    (
      (vault-information (unwrap! (map-get? medical-vault-repository { entry-identifier: entry-identifier }) ERROR_ENTRY_MISSING))
      (vault-custodian (get custodian-principal vault-information))
      (termination-height (+ block-height authorization-span))
    )
    (asserts! (confirm-entry-existence entry-identifier) ERROR_ENTRY_MISSING)
    (asserts! (or 
      (is-eq tx-sender vault-custodian) 
      (is-eq tx-sender contract-deployer)
    ) ERROR_ACCESS_DENIED)

    (asserts! (> authorization-span u0) ERROR_VALIDATION_FAILED)
    (asserts! (<= authorization-span u1440) ERROR_VALIDATION_FAILED)
    (asserts! (and (>= privilege-tier u1) (<= privilege-tier u3)) ERROR_PRIVILEGE_INSUFFICIENT)

    (asserts! (not (is-eq beneficiary-principal tx-sender)) ERROR_AUTH_MISMATCH)

    (let
      (
        (viewing-capability (>= privilege-tier u1))
        (modification-capability (>= privilege-tier u2))
        (elevated-capability (>= privilege-tier u3))
      )

      (if elevated-capability
        (asserts! (is-eq tx-sender contract-deployer) ERROR_DEPLOYER_RESTRICTED)
        true
      )

      (map-set viewer-authorization-map
        { entry-identifier: entry-identifier, authorized-viewer: beneficiary-principal }
        { access-granted: viewing-capability }
      )

      (let
        (
          (authorization-details {
            grantor-principal: tx-sender,
            grant-height: block-height,
            expiration-height: termination-height,
            tier-level: privilege-tier,
            associated-magnitude: (get payload-magnitude vault-information)
          })
        )

        (let
          (
            (magnitude-boundary (if (is-eq privilege-tier u3) 
              u1000000000
              (if (is-eq privilege-tier u2)
                u100000
                u10000
              )
            ))
            (present-magnitude (get payload-magnitude vault-information))
          )

          (asserts! (<= present-magnitude magnitude-boundary) ERROR_THRESHOLD_BREACH)

          (asserts! (> termination-height block-height) ERROR_VALIDATION_FAILED)

          (let
            (
              (hazard-quotient (+ 
                (* privilege-tier u10)
                (if (> authorization-span u720) u50 u0)
                (if (> present-magnitude u50000) u30 u0)
              ))
            )

            (asserts! (< hazard-quotient u150) ERROR_PRIVILEGE_INSUFFICIENT)

            (ok { 
              authorization-confirmed: true,
              beneficiary-address: beneficiary-principal,
              tier-level: privilege-tier,
              duration-blocks: authorization-span,
              termination-block: termination-height,
              hazard-score: hazard-quotient,
              grant-block: block-height,
              grantor-address: tx-sender
            })
          )
        )
      )
    )
  )
)

(define-public (execute-multiphase-validation 
  (entry-identifier uint)
  (validation-token uint)
  (anticipated-magnitude-range uint)
)
  (let
    (
      (vault-information (unwrap! (map-get? medical-vault-repository { entry-identifier: entry-identifier }) ERROR_ENTRY_MISSING))
      (present-magnitude (get payload-magnitude vault-information))
      (vault-custodian (get custodian-principal vault-information))
      (vault-inception-height (get inception-height vault-information))
      (derived-checksum (+ entry-identifier present-magnitude block-height))
    )
    (asserts! (confirm-entry-existence entry-identifier) ERROR_ENTRY_MISSING)
    (asserts! (is-eq vault-custodian tx-sender) ERROR_ACCESS_DENIED)

    (asserts! (> validation-token u0) ERROR_VALIDATION_FAILED)
    (asserts! (< validation-token u999999) ERROR_VALIDATION_FAILED)
    (asserts! (> anticipated-magnitude-range u0) ERROR_THRESHOLD_BREACH)

    (asserts! 
      (and 
        (>= present-magnitude (- anticipated-magnitude-range u1000))
        (<= present-magnitude (+ anticipated-magnitude-range u1000))
      ) 
      ERROR_THRESHOLD_BREACH
    )

    (asserts! (> block-height vault-inception-height) ERROR_VALIDATION_FAILED)

    (asserts! 
      (is-eq 
        (mod validation-token u1000) 
        (mod derived-checksum u1000)
      ) 
      ERROR_AUTH_MISMATCH
    )

    (map-set viewer-authorization-map
      { entry-identifier: entry-identifier, authorized-viewer: tx-sender }
      { access-granted: true }
    )

    (ok { 
      validation-successful: true, 
      checksum-value: derived-checksum, 
      validation-block: block-height 
    })
  )
)


(define-private (verify-label-format (label (string-ascii 32)))
  (and 
    (> (len label) u0)
    (< (len label) u33)
  )
)

(define-private (verify-label-collection (labels (list 10 (string-ascii 32))))
  (and
    (> (len labels) u0)
    (<= (len labels) u10)
    (is-eq (len (filter verify-label-format labels)) (len labels))
  )
)

(define-private (retrieve-payload-magnitude (entry-identifier uint))
  (default-to u0
    (get payload-magnitude
      (map-get? medical-vault-repository { entry-identifier: entry-identifier })
    )
  )
)

(define-private (confirm-entry-existence (entry-identifier uint))
  (is-some (map-get? medical-vault-repository { entry-identifier: entry-identifier }))
)

(define-private (validate-custodian-match (entry-identifier uint) (custodian-principal principal))
  (match (map-get? medical-vault-repository { entry-identifier: entry-identifier })
    vault-information (is-eq (get custodian-principal vault-information) custodian-principal)
    false
  )
)

(define-public (initialize-medical-vault 
  (subject-reference (string-ascii 64))
  (payload-magnitude uint)
  (medical-summary (string-ascii 128))
  (metadata-labels (list 10 (string-ascii 32)))
)
  (let
    (
      (incremented-identifier (+ (var-get registry-entry-counter) u1))
    )
    (asserts! (> (len subject-reference) u0) ERROR_VALIDATION_FAILED)
    (asserts! (< (len subject-reference) u65) ERROR_VALIDATION_FAILED)
    (asserts! (> payload-magnitude u0) ERROR_THRESHOLD_BREACH)
    (asserts! (< payload-magnitude u1000000000) ERROR_THRESHOLD_BREACH)
    (asserts! (> (len medical-summary) u0) ERROR_VALIDATION_FAILED)
    (asserts! (< (len medical-summary) u129) ERROR_VALIDATION_FAILED)
    (asserts! (verify-label-collection metadata-labels) ERROR_TAG_FORMAT_INVALID)

    (map-insert medical-vault-repository
      { entry-identifier: incremented-identifier }
      {
        subject-reference: subject-reference,
        custodian-principal: tx-sender,
        payload-magnitude: payload-magnitude,
        inception-height: block-height,
        medical-summary: medical-summary,
        metadata-labels: metadata-labels
      }
    )

    (map-insert viewer-authorization-map
      { entry-identifier: incremented-identifier, authorized-viewer: tx-sender }
      { access-granted: true }
    )

    (var-set registry-entry-counter incremented-identifier)
    (ok incremented-identifier)
  )
)

(define-public (update-vault-properties 
  (entry-identifier uint)
  (revised-subject-reference (string-ascii 64))
  (revised-payload-magnitude uint)
  (revised-medical-summary (string-ascii 128))
  (revised-metadata-labels (list 10 (string-ascii 32)))
)
  (let
    (
      (retrieved-vault-information (unwrap! (map-get? medical-vault-repository { entry-identifier: entry-identifier }) ERROR_ENTRY_MISSING))
    )
    (asserts! (confirm-entry-existence entry-identifier) ERROR_ENTRY_MISSING)
    (asserts! (is-eq (get custodian-principal retrieved-vault-information) tx-sender) ERROR_ACCESS_DENIED)
    (asserts! (> (len revised-subject-reference) u0) ERROR_VALIDATION_FAILED)
    (asserts! (< (len revised-subject-reference) u65) ERROR_VALIDATION_FAILED)
    (asserts! (> revised-payload-magnitude u0) ERROR_THRESHOLD_BREACH)
    (asserts! (< revised-payload-magnitude u1000000000) ERROR_THRESHOLD_BREACH)
    (asserts! (> (len revised-medical-summary) u0) ERROR_VALIDATION_FAILED)
    (asserts! (< (len revised-medical-summary) u129) ERROR_VALIDATION_FAILED)
    (asserts! (verify-label-collection revised-metadata-labels) ERROR_TAG_FORMAT_INVALID)

    (map-set medical-vault-repository
      { entry-identifier: entry-identifier }
      (merge retrieved-vault-information { 
        subject-reference: revised-subject-reference, 
        payload-magnitude: revised-payload-magnitude, 
        medical-summary: revised-medical-summary, 
        metadata-labels: revised-metadata-labels 
      })
    )
    (ok true)
  )
)

(define-public (transfer-vault-ownership (entry-identifier uint) (successor-custodian principal))
  (let
    (
      (present-vault-information (unwrap! (map-get? medical-vault-repository { entry-identifier: entry-identifier }) ERROR_ENTRY_MISSING))
    )
    (asserts! (confirm-entry-existence entry-identifier) ERROR_ENTRY_MISSING)
    (asserts! (is-eq (get custodian-principal present-vault-information) tx-sender) ERROR_ACCESS_DENIED)

    (map-set medical-vault-repository
      { entry-identifier: entry-identifier }
      (merge present-vault-information { custodian-principal: successor-custodian })
    )
    (ok true)
  )
)


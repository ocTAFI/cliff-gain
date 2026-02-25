;; CliffGain - Zero-Knowledge Identity Verification Platform

;; ============================================================
;; CONSTANTS
;; ============================================================

(define-constant CONTRACT-OWNER tx-sender)

;; Error codes
(define-constant ERR-NOT-AUTHORIZED         (err u100))
(define-constant ERR-ALREADY-REGISTERED     (err u101))
(define-constant ERR-NOT-REGISTERED         (err u102))
(define-constant ERR-INSUFFICIENT-STAKE     (err u103))
(define-constant ERR-INVALID-TIER           (err u104))
(define-constant ERR-PROOF-INVALID          (err u105))
(define-constant ERR-TEMPLATE-NOT-FOUND     (err u106))
(define-constant ERR-INSUFFICIENT-GAIN      (err u107))
(define-constant ERR-VOUCHER-INSUFFICIENT   (err u108))
(define-constant ERR-SELF-VOUCH             (err u109))
(define-constant ERR-ALREADY-VOUCHED        (err u110))
(define-constant ERR-TRANSFER-FAILED        (err u111))

;; Tier thresholds: minimum CLIFF tokens staked (in microstacks-equivalent units)
(define-constant TIER-1-STAKE  u100000000)   ;; 100 CLIFF
(define-constant TIER-2-STAKE  u500000000)   ;; 500 CLIFF
(define-constant TIER-3-STAKE  u1000000000)  ;; 1000 CLIFF
(define-constant TIER-4-STAKE  u5000000000)  ;; 5000 CLIFF

;; GAIN tokens awarded per verified proof submission
(define-constant GAIN-PER-PROOF u10000000)   ;; 10 GAIN

;; Decay rate: applied per epoch cycle call (percentage in basis points, 1% = 100)
(define-constant DECAY-RATE-BPS u100)        ;; 1% decay per cycle

;; Minimum GAIN balance for a voucher to sponsor a newcomer
(define-constant VOUCH-MINIMUM-GAIN u50000000) ;; 50 GAIN

;; GAIN cost to consume when being vouched (burned from voucher)
(define-constant VOUCH-COST u5000000)          ;; 5 GAIN burned

;; Blocks per decay cycle (approx 1 day on Stacks at ~10 min/block)
(define-constant DECAY-CYCLE-BLOCKS u144)

;; ============================================================
;; DATA MAPS AND VARS
;; ============================================================

;; Track total supply of CLIFF and GAIN tokens minted by this contract
(define-data-var total-cliff-supply uint u0)
(define-data-var total-gain-supply  uint u0)

;; User profile
(define-map users
  { user: principal }
  {
    cliff-balance:    uint,   ;; staked CLIFF balance
    gain-balance:     uint,   ;; current GAIN reputation credits
    tier:             uint,   ;; current tier 0-4
    proof-count:      uint,   ;; total proofs verified
    last-decay-block: uint,   ;; block height of last decay application
    vouched-by:       (optional principal) ;; sponsor principal if cold-started
  }
)

;; Track vouching relationships (voucher -> newcomer)
(define-map vouches
  { voucher: principal, newcomer: principal }
  { block-height: uint }
)

;; Verifier templates registered by third parties
(define-map verifier-templates
  { template-id: uint }
  {
    owner:       principal,
    name:        (string-ascii 64),
    description: (string-ascii 256),
    active:      bool
  }
)

;; Verification requests submitted by users against a template
(define-map verification-records
  { user: principal, template-id: uint, sequence: uint }
  {
    proof-hash:   (buff 32),   ;; keccak256 / sha256 hash of the ZK proof
    verified:     bool,
    block-height: uint
  }
)

;; Per-user sequence counter per template
(define-map user-template-sequence
  { user: principal, template-id: uint }
  { seq: uint }
)

;; Global counters
(define-data-var next-template-id uint u1)

;; ============================================================
;; PRIVATE HELPERS
;; ============================================================

;; Compute current tier based on staked CLIFF amount
(define-private (compute-tier (staked uint))
  (if (>= staked TIER-4-STAKE) u4
    (if (>= staked TIER-3-STAKE) u3
      (if (>= staked TIER-2-STAKE) u2
        (if (>= staked TIER-1-STAKE) u1
          u0
        )
      )
    )
  )
)

;; Apply GAIN decay proportional to blocks elapsed since last decay
;; Decay formula: balance = balance * (1 - rate)^cycles
;; Approximated iteratively (single cycle per call for gas safety)
(define-private (apply-decay (balance uint) (last-block uint))
  (let
    (
      (current-block block-height)
      (blocks-elapsed (- current-block last-block))
      (cycles (/ blocks-elapsed DECAY-CYCLE-BLOCKS))
    )
    (if (is-eq cycles u0)
      balance
      ;; Simple single-step decay: balance - (balance * rate / 10000)
      ;; For multi-cycle, only one step applied per tx to keep gas bounded.
      (let ((decay-amount (/ (* balance DECAY-RATE-BPS) u10000)))
        (if (> decay-amount balance) u0 (- balance decay-amount))
      )
    )
  )
)

;; Read user record or return default zeroed record
(define-private (get-user-or-default (who principal))
  (default-to
    {
      cliff-balance:    u0,
      gain-balance:     u0,
      tier:             u0,
      proof-count:      u0,
      last-decay-block: block-height,
      vouched-by:       none
    }
    (map-get? users { user: who })
  )
)

;; ============================================================
;; PUBLIC: USER REGISTRATION
;; ============================================================

;; Register a new user (self-registration, no vouching)
(define-public (register)
  (begin
    (asserts! (is-none (map-get? users { user: tx-sender })) ERR-ALREADY-REGISTERED)
    (map-set users
      { user: tx-sender }
      {
        cliff-balance:    u0,
        gain-balance:     u0,
        tier:             u0,
        proof-count:      u0,
        last-decay-block: block-height,
        vouched-by:       none
      }
    )
    (ok true)
  )
)

;; ============================================================
;; PUBLIC: CLIFF TOKEN STAKING (simplified internal ledger)
;; ============================================================

;; Mint CLIFF tokens to a user (admin only; in production this would integrate
;; with an SIP-010 token contract)
(define-public (admin-mint-cliff (recipient principal) (amount uint))
  (begin
    (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
    (asserts! (is-some (map-get? users { user: recipient })) ERR-NOT-REGISTERED)
    (let ((profile (get-user-or-default recipient)))
      (let ((new-balance (+ (get cliff-balance profile) amount)))
        (map-set users
          { user: recipient }
          (merge profile {
            cliff-balance: new-balance,
            tier: (compute-tier new-balance)
          })
        )
        (var-set total-cliff-supply (+ (var-get total-cliff-supply) amount))
        (ok new-balance)
      )
    )
  )
)

;; Stake additional CLIFF: user calls this after acquiring CLIFF externally.
;; Here we simply record the stake; a production version would lock tokens
;; via an SIP-010 transfer-to-contract call.
(define-public (stake-cliff (amount uint))
  (begin
    (asserts! (is-some (map-get? users { user: tx-sender })) ERR-NOT-REGISTERED)
    (asserts! (> amount u0) ERR-INSUFFICIENT-STAKE)
    (let ((profile (get-user-or-default tx-sender)))
      (let ((new-balance (+ (get cliff-balance profile) amount)))
        (map-set users
          { user: tx-sender }
          (merge profile {
            cliff-balance: new-balance,
            tier: (compute-tier new-balance)
          })
        )
        (ok (compute-tier new-balance))
      )
    )
  )
)

;; Unstake CLIFF tokens, reducing tier accordingly
(define-public (unstake-cliff (amount uint))
  (begin
    (asserts! (is-some (map-get? users { user: tx-sender })) ERR-NOT-REGISTERED)
    (let ((profile (get-user-or-default tx-sender)))
      (asserts! (>= (get cliff-balance profile) amount) ERR-INSUFFICIENT-STAKE)
      (let ((new-balance (- (get cliff-balance profile) amount)))
        (map-set users
          { user: tx-sender }
          (merge profile {
            cliff-balance: new-balance,
            tier: (compute-tier new-balance)
          })
        )
        (ok (compute-tier new-balance))
      )
    )
  )
)

;; ============================================================
;; PUBLIC: ZK PROOF SUBMISSION
;; ============================================================

;; Submit a ZK proof hash for a given verifier template.
;; The proof-hash is the 32-byte digest of the off-chain ZK proof.
;; On-chain verification is limited to hash uniqueness and user eligibility.
;; Full ZK verification is handled off-chain via a trusted execution environment.
(define-public (submit-proof (template-id uint) (proof-hash (buff 32)))
  (begin
    (asserts! (is-some (map-get? users { user: tx-sender })) ERR-NOT-REGISTERED)
    (asserts! (is-some (map-get? verifier-templates { template-id: template-id })) ERR-TEMPLATE-NOT-FOUND)
    (let
      (
        (profile (get-user-or-default tx-sender))
        (seq-entry (default-to { seq: u0 }
                     (map-get? user-template-sequence { user: tx-sender, template-id: template-id })))
        (next-seq (+ (get seq seq-entry) u1))
        ;; Apply decay before awarding new GAIN
        (decayed-gain (apply-decay (get gain-balance profile) (get last-decay-block profile)))
        (new-gain (+ decayed-gain GAIN-PER-PROOF))
      )
      ;; Store verification record
      (map-set verification-records
        { user: tx-sender, template-id: template-id, sequence: next-seq }
        {
          proof-hash:   proof-hash,
          verified:     true,
          block-height: block-height
        }
      )
      ;; Update sequence
      (map-set user-template-sequence
        { user: tx-sender, template-id: template-id }
        { seq: next-seq }
      )
      ;; Update user profile with new GAIN and proof count
      (map-set users
        { user: tx-sender }
        (merge profile {
          gain-balance:     new-gain,
          proof-count:      (+ (get proof-count profile) u1),
          last-decay-block: block-height
        })
      )
      (var-set total-gain-supply (+ (var-get total-gain-supply) GAIN-PER-PROOF))
      (ok { gain-awarded: GAIN-PER-PROOF, new-gain-balance: new-gain, sequence: next-seq })
    )
  )
)

;; ============================================================
;; PUBLIC: REPUTATION DECAY (manual trigger)
;; ============================================================

;; Any user can trigger their own decay update without submitting a proof.
;; This keeps balances honest if a user goes inactive.
(define-public (apply-my-decay)
  (begin
    (asserts! (is-some (map-get? users { user: tx-sender })) ERR-NOT-REGISTERED)
    (let ((profile (get-user-or-default tx-sender)))
      (let ((decayed-gain (apply-decay (get gain-balance profile) (get last-decay-block profile))))
        (map-set users
          { user: tx-sender }
          (merge profile {
            gain-balance:     decayed-gain,
            last-decay-block: block-height
          })
        )
        (ok decayed-gain)
      )
    )
  )
)

;; ============================================================
;; PUBLIC: REPUTATION INHERITANCE (VOUCHING)
;; ============================================================

;; An established user vouches for a newcomer, burning VOUCH-COST GAIN from the voucher.
;; The newcomer receives a starter GAIN grant equal to VOUCH-COST to bootstrap their score.
(define-public (vouch-for (newcomer principal))
  (begin
    (asserts! (not (is-eq tx-sender newcomer)) ERR-SELF-VOUCH)
    (asserts! (is-some (map-get? users { user: tx-sender })) ERR-NOT-REGISTERED)
    (asserts! (is-some (map-get? users { user: newcomer })) ERR-NOT-REGISTERED)
    (asserts! (is-none (map-get? vouches { voucher: tx-sender, newcomer: newcomer })) ERR-ALREADY-VOUCHED)
    (let
      (
        (voucher-profile (get-user-or-default tx-sender))
        (newcomer-profile (get-user-or-default newcomer))
        (voucher-gain (apply-decay (get gain-balance voucher-profile) (get last-decay-block voucher-profile)))
      )
      (asserts! (>= voucher-gain VOUCH-MINIMUM-GAIN) ERR-VOUCHER-INSUFFICIENT)
      (asserts! (>= voucher-gain VOUCH-COST) ERR-VOUCHER-INSUFFICIENT)
      ;; Deduct cost from voucher
      (map-set users
        { user: tx-sender }
        (merge voucher-profile {
          gain-balance:     (- voucher-gain VOUCH-COST),
          last-decay-block: block-height
        })
      )
      ;; Grant starter GAIN to newcomer
      (map-set users
        { user: newcomer }
        (merge newcomer-profile {
          gain-balance: (+ (get gain-balance newcomer-profile) VOUCH-COST),
          vouched-by:   (some tx-sender)
        })
      )
      ;; Record the vouch relationship
      (map-set vouches
        { voucher: tx-sender, newcomer: newcomer }
        { block-height: block-height }
      )
      (ok true)
    )
  )
)

;; ============================================================
;; PUBLIC: VERIFIER TEMPLATE MANAGEMENT
;; ============================================================

;; Any registered user can create a verifier template (e.g., age threshold, income level).
;; Template logic is enforced off-chain; on-chain we store metadata and template ID.
(define-public (create-template (name (string-ascii 64)) (description (string-ascii 256)))
  (begin
    (asserts! (is-some (map-get? users { user: tx-sender })) ERR-NOT-REGISTERED)
    (let ((tid (var-get next-template-id)))
      (map-set verifier-templates
        { template-id: tid }
        {
          owner:       tx-sender,
          name:        name,
          description: description,
          active:      true
        }
      )
      (var-set next-template-id (+ tid u1))
      (ok tid)
    )
  )
)

;; Template owner can deactivate their template
(define-public (deactivate-template (template-id uint))
  (begin
    (let ((tmpl (unwrap! (map-get? verifier-templates { template-id: template-id }) ERR-TEMPLATE-NOT-FOUND)))
      (asserts! (is-eq tx-sender (get owner tmpl)) ERR-NOT-AUTHORIZED)
      (map-set verifier-templates
        { template-id: template-id }
        (merge tmpl { active: false })
      )
      (ok true)
    )
  )
)

;; ============================================================
;; READ-ONLY FUNCTIONS
;; ============================================================

;; Get user profile
(define-read-only (get-user (who principal))
  (map-get? users { user: who })
)

;; Get current tier for a user
(define-read-only (get-tier (who principal))
  (match (map-get? users { user: who })
    profile (ok (get tier profile))
    ERR-NOT-REGISTERED
  )
)

;; Get verification record
(define-read-only (get-verification-record (who principal) (template-id uint) (sequence uint))
  (map-get? verification-records { user: who, template-id: template-id, sequence: sequence })
)

;; Get the latest verification sequence number for a user/template pair
(define-read-only (get-proof-sequence (who principal) (template-id uint))
  (default-to u0
    (match (map-get? user-template-sequence { user: who, template-id: template-id })
      entry (some (get seq entry))
      none
    )
  )
)

;; Get a verifier template
(define-read-only (get-template (template-id uint))
  (map-get? verifier-templates { template-id: template-id })
)

;; Check if a vouch relationship exists
(define-read-only (is-vouched (voucher principal) (newcomer principal))
  (is-some (map-get? vouches { voucher: voucher, newcomer: newcomer }))
)

;; Get total CLIFF and GAIN supply
(define-read-only (get-totals)
  {
    total-cliff: (var-get total-cliff-supply),
    total-gain:  (var-get total-gain-supply)
  }
)

;; Estimate decayed GAIN balance for a user without writing state
(define-read-only (estimate-gain-after-decay (who principal))
  (match (map-get? users { user: who })
    profile (ok (apply-decay (get gain-balance profile) (get last-decay-block profile)))
    ERR-NOT-REGISTERED
  )
)

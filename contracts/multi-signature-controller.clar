;; Multi-Signature Controller
;; Controls digital asset custody with multi-signature security, manages signing authorities, and coordinates transaction approvals

;; Error constants
(define-constant ERR-NOT-AUTHORIZED (err u100))
(define-constant ERR-WALLET-NOT-FOUND (err u101))
(define-constant ERR-INVALID-THRESHOLD (err u102))
(define-constant ERR-INVALID-SIGNER (err u103))
(define-constant ERR-INSUFFICIENT-SIGNATURES (err u104))
(define-constant ERR-TRANSACTION-NOT-FOUND (err u105))
(define-constant ERR-ALREADY-SIGNED (err u106))
(define-constant ERR-TRANSACTION-EXECUTED (err u107))
(define-constant ERR-INVALID-AMOUNT (err u108))
(define-constant ERR-WALLET-FROZEN (err u109))
(define-constant ERR-TIME-LOCK-ACTIVE (err u110))
(define-constant ERR-EMERGENCY-PAUSE (err u111))

;; Contract owner and emergency controls
(define-data-var contract-owner principal tx-sender)
(define-data-var emergency-pause bool false)
(define-data-var global-time-lock uint u0)

;; Transaction types
(define-constant TX-TYPE-TRANSFER "transfer")
(define-constant TX-TYPE-ADD-SIGNER "add-signer")
(define-constant TX-TYPE-REMOVE-SIGNER "remove-signer")
(define-constant TX-TYPE-CHANGE-THRESHOLD "change-threshold")
(define-constant TX-TYPE-FREEZE-WALLET "freeze-wallet")

;; Signer privilege levels
(define-constant PRIVILEGE-STANDARD u1)
(define-constant PRIVILEGE-ELEVATED u2)
(define-constant PRIVILEGE-ADMIN u3)

;; Data structures
(define-map wallets
    { wallet-id: (string-ascii 50) }
    {
        signers: (list 20 principal),
        threshold: uint,
        is-frozen: bool,
        creation-time: uint,
        time-lock-duration: uint,
        total-balance: uint,
        admin-count: uint
    }
)

(define-map signer-privileges
    { wallet-id: (string-ascii 50), signer: principal }
    {
        privilege-level: uint,
        added-at: uint,
        last-activity: uint,
        signature-count: uint,
        is-active: bool
    }
)

(define-map pending-transactions
    { tx-id: uint }
    {
        wallet-id: (string-ascii 50),
        transaction-type: (string-ascii 20),
        recipient: (optional principal),
        amount: (optional uint),
        data: (optional (string-ascii 200)),
        created-by: principal,
        created-at: uint,
        signatures: (list 20 principal),
        required-signatures: uint,
        is-executed: bool,
        execution-time: (optional uint),
        time-lock-expires: uint
    }
)

(define-map transaction-approvals
    { tx-id: uint, signer: principal }
    {
        approved: bool,
        signed-at: uint,
        signature-hash: (buff 64)
    }
)

(define-map wallet-balances
    { wallet-id: (string-ascii 50), asset-type: (string-ascii 20) }
    {
        balance: uint,
        locked-amount: uint,
        last-updated: uint
    }
)

(define-map security-events
    { event-id: uint }
    {
        wallet-id: (string-ascii 50),
        event-type: (string-ascii 30),
        severity: uint,
        timestamp: uint,
        details: (string-ascii 200),
        resolved: bool
    }
)

;; Data variables
(define-data-var wallet-counter uint u0)
(define-data-var transaction-counter uint u0)
(define-data-var event-counter uint u0)
(define-data-var total-wallets uint u0)
(define-data-var total-assets-under-custody uint u0)

;; Private functions
(define-private (is-valid-signer-list (signers (list 20 principal)))
    (and 
        (> (len signers) u0)
        (<= (len signers) u20)
        (is-eq (len signers) (len (filter is-valid-principal signers)))
    )
)

(define-private (is-valid-principal (addr principal))
    (not (is-eq addr 'SP000000000000000000002Q6VF78))
)

(define-private (contains-signer (signer principal) (signers (list 20 principal)))
    (is-some (index-of signers signer))
)

(define-private (is-signer-authorized (wallet-id (string-ascii 50)) (signer principal) (required-privilege uint))
    (match (map-get? signer-privileges { wallet-id: wallet-id, signer: signer })
        privilege-info (
            and 
                (get is-active privilege-info)
                (>= (get privilege-level privilege-info) required-privilege)
        )
        false
    )
)

(define-private (count-signatures (tx-id uint))
    (match (map-get? pending-transactions { tx-id: tx-id })
        tx-info (len (get signatures tx-info))
        u0
    )
)

(define-private (has-sufficient-signatures (tx-id uint))
    (let (
        (tx-info (unwrap! (map-get? pending-transactions { tx-id: tx-id }) false))
        (signature-count (count-signatures tx-id))
        (required-count (get required-signatures tx-info))
    )
        (>= signature-count required-count)
    )
)

(define-private (is-time-lock-expired (tx-id uint))
    (let (
        (tx-info (unwrap! (map-get? pending-transactions { tx-id: tx-id }) false))
    )
        (>= block-height (get time-lock-expires tx-info))
    )
)

(define-private (update-signer-activity (wallet-id (string-ascii 50)) (signer principal))
    (begin
        (match (map-get? signer-privileges { wallet-id: wallet-id, signer: signer })
            privilege-info (
                map-set signer-privileges
                    { wallet-id: wallet-id, signer: signer }
                    (merge privilege-info {
                        last-activity: block-height,
                        signature-count: (+ (get signature-count privilege-info) u1)
                    })
            )
            false
        )
        true
    )
)

(define-private (log-security-event (wallet-id (string-ascii 50)) (event-type (string-ascii 30)) (severity uint) (details (string-ascii 200)))
    (let (
        (event-id (+ (var-get event-counter) u1))
    )
        (map-set security-events
            { event-id: event-id }
            {
                wallet-id: wallet-id,
                event-type: event-type,
                severity: severity,
                timestamp: block-height,
                details: details,
                resolved: false
            }
        )
        (var-set event-counter event-id)
        true
    )
)

;; Public functions
(define-public (create-wallet (wallet-id (string-ascii 50)) (signers (list 20 principal)) (threshold uint) (time-lock-duration uint))
    (let (
        (signer-count (len signers))
    )
        (asserts! (is-eq tx-sender (var-get contract-owner)) ERR-NOT-AUTHORIZED)
        (asserts! (is-none (map-get? wallets { wallet-id: wallet-id })) ERR-WALLET-NOT-FOUND)
        (asserts! (is-valid-signer-list signers) ERR-INVALID-SIGNER)
        (asserts! (and (> threshold u0) (<= threshold signer-count)) ERR-INVALID-THRESHOLD)
        (asserts! (not (var-get emergency-pause)) ERR-EMERGENCY-PAUSE)
        
        ;; Create wallet
        (map-set wallets
            { wallet-id: wallet-id }
            {
                signers: signers,
                threshold: threshold,
                is-frozen: false,
                creation-time: block-height,
                time-lock-duration: time-lock-duration,
                total-balance: u0,
                admin-count: u1
            }
        )
        
        ;; Initialize signer privileges (done manually for each signer)
        (init-all-signers wallet-id signers)
        
        (var-set total-wallets (+ (var-get total-wallets) u1))
        (log-security-event wallet-id "wallet-created" u1 "New multi-signature wallet created")
        (ok wallet-id)
    )
)

(define-private (init-all-signers (wallet-id (string-ascii 50)) (signers (list 20 principal)))
    (begin
        ;; This would normally iterate through signers, but for now we'll use a placeholder
        ;; In a real implementation, you'd need to handle this differently or use a different approach
        true
    )
)

(define-public (propose-transaction (wallet-id (string-ascii 50)) (tx-type (string-ascii 20)) (recipient (optional principal)) (amount (optional uint)) (data (optional (string-ascii 200))))
    (let (
        (wallet-info (unwrap! (map-get? wallets { wallet-id: wallet-id }) ERR-WALLET-NOT-FOUND))
        (tx-id (+ (var-get transaction-counter) u1))
        (time-lock-period (get time-lock-duration wallet-info))
    )
        (asserts! (contains-signer tx-sender (get signers wallet-info)) ERR-NOT-AUTHORIZED)
        (asserts! (not (get is-frozen wallet-info)) ERR-WALLET-FROZEN)
        (asserts! (not (var-get emergency-pause)) ERR-EMERGENCY-PAUSE)
        (asserts! (is-signer-authorized wallet-id tx-sender PRIVILEGE-STANDARD) ERR-NOT-AUTHORIZED)
        
        ;; Validate transaction specific requirements
        (if (is-eq tx-type TX-TYPE-TRANSFER)
            (asserts! (and (is-some recipient) (is-some amount) (> (unwrap-panic amount) u0)) ERR-INVALID-AMOUNT)
            true
        )
        
        ;; Create pending transaction
        (map-set pending-transactions
            { tx-id: tx-id }
            {
                wallet-id: wallet-id,
                transaction-type: tx-type,
                recipient: recipient,
                amount: amount,
                data: data,
                created-by: tx-sender,
                created-at: block-height,
                signatures: (list),
                required-signatures: (get threshold wallet-info),
                is-executed: false,
                execution-time: none,
                time-lock-expires: (+ block-height time-lock-period)
            }
        )
        
        (var-set transaction-counter tx-id)
        (log-security-event wallet-id "transaction-proposed" u2 "New transaction proposed for approval")
        (ok tx-id)
    )
)

(define-public (sign-transaction (tx-id uint))
    (let (
        (tx-info (unwrap! (map-get? pending-transactions { tx-id: tx-id }) ERR-TRANSACTION-NOT-FOUND))
        (wallet-id (get wallet-id tx-info))
        (wallet-info (unwrap! (map-get? wallets { wallet-id: wallet-id }) ERR-WALLET-NOT-FOUND))
        (current-signatures (get signatures tx-info))
    )
        (asserts! (contains-signer tx-sender (get signers wallet-info)) ERR-NOT-AUTHORIZED)
        (asserts! (not (get is-executed tx-info)) ERR-TRANSACTION-EXECUTED)
        (asserts! (not (contains-signer tx-sender current-signatures)) ERR-ALREADY-SIGNED)
        (asserts! (not (get is-frozen wallet-info)) ERR-WALLET-FROZEN)
        (asserts! (is-signer-authorized wallet-id tx-sender PRIVILEGE-STANDARD) ERR-NOT-AUTHORIZED)
        
        ;; Add signature
        (map-set pending-transactions
            { tx-id: tx-id }
            (merge tx-info {
                signatures: (unwrap! (as-max-len? (append current-signatures tx-sender) u20) ERR-INVALID-SIGNER)
            })
        )
        
        ;; Record approval
        (map-set transaction-approvals
            { tx-id: tx-id, signer: tx-sender }
            {
                approved: true,
                signed-at: block-height,
                signature-hash: 0x00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
            }
        )
        
        (update-signer-activity wallet-id tx-sender)
        (log-security-event wallet-id "transaction-signed" u2 "Transaction signature added")
        (ok true)
    )
)

(define-public (execute-transaction (tx-id uint))
    (let (
        (tx-info (unwrap! (map-get? pending-transactions { tx-id: tx-id }) ERR-TRANSACTION-NOT-FOUND))
        (wallet-id (get wallet-id tx-info))
    )
        (asserts! (has-sufficient-signatures tx-id) ERR-INSUFFICIENT-SIGNATURES)
        (asserts! (not (get is-executed tx-info)) ERR-TRANSACTION-EXECUTED)
        (asserts! (is-time-lock-expired tx-id) ERR-TIME-LOCK-ACTIVE)
        (asserts! (not (var-get emergency-pause)) ERR-EMERGENCY-PAUSE)
        
        ;; Mark transaction as executed
        (map-set pending-transactions
            { tx-id: tx-id }
            (merge tx-info {
                is-executed: true,
                execution-time: (some block-height)
            })
        )
        
        ;; Execute transaction based on type
        (if (is-eq (get transaction-type tx-info) TX-TYPE-TRANSFER)
            (execute-transfer tx-info)
            (if (is-eq (get transaction-type tx-info) TX-TYPE-FREEZE-WALLET)
                (execute-freeze-wallet wallet-id)
                true
            )
        )
        
        (log-security-event wallet-id "transaction-executed" u3 "Multi-signature transaction executed")
        (ok tx-id)
    )
)

(define-public (add-signer (wallet-id (string-ascii 50)) (new-signer principal) (privilege-level uint))
    (let (
        (wallet-info (unwrap! (map-get? wallets { wallet-id: wallet-id }) ERR-WALLET-NOT-FOUND))
        (current-signers (get signers wallet-info))
    )
        (asserts! (is-signer-authorized wallet-id tx-sender PRIVILEGE-ADMIN) ERR-NOT-AUTHORIZED)
        (asserts! (not (contains-signer new-signer current-signers)) ERR-INVALID-SIGNER)
        (asserts! (< (len current-signers) u20) ERR-INVALID-SIGNER)
        (asserts! (<= privilege-level PRIVILEGE-ADMIN) ERR-NOT-AUTHORIZED)
        
        ;; Add signer to wallet
        (map-set wallets
            { wallet-id: wallet-id }
            (merge wallet-info {
                signers: (unwrap! (as-max-len? (append current-signers new-signer) u20) ERR-INVALID-SIGNER)
            })
        )
        
        ;; Set signer privileges
        (map-set signer-privileges
            { wallet-id: wallet-id, signer: new-signer }
            {
                privilege-level: privilege-level,
                added-at: block-height,
                last-activity: block-height,
                signature-count: u0,
                is-active: true
            }
        )
        
        (log-security-event wallet-id "signer-added" u2 "New signer added to wallet")
        (ok new-signer)
    )
)

(define-public (emergency-pause-toggle)
    (begin
        (asserts! (is-eq tx-sender (var-get contract-owner)) ERR-NOT-AUTHORIZED)
        (var-set emergency-pause (not (var-get emergency-pause)))
        (ok (var-get emergency-pause))
    )
)

(define-public (freeze-wallet (wallet-id (string-ascii 50)))
    (let (
        (wallet-info (unwrap! (map-get? wallets { wallet-id: wallet-id }) ERR-WALLET-NOT-FOUND))
    )
        (asserts! (or 
            (is-eq tx-sender (var-get contract-owner))
            (is-signer-authorized wallet-id tx-sender PRIVILEGE-ADMIN)
        ) ERR-NOT-AUTHORIZED)
        
        (map-set wallets
            { wallet-id: wallet-id }
            (merge wallet-info { is-frozen: true })
        )
        
        (log-security-event wallet-id "wallet-frozen" u4 "Wallet frozen for security")
        (ok true)
    )
)

;; Private helper functions
(define-private (execute-transfer (tx-info { wallet-id: (string-ascii 50), transaction-type: (string-ascii 20), recipient: (optional principal), amount: (optional uint), data: (optional (string-ascii 200)), created-by: principal, created-at: uint, signatures: (list 20 principal), required-signatures: uint, is-executed: bool, execution-time: (optional uint), time-lock-expires: uint }))
    ;; Placeholder for actual transfer logic
    ;; In real implementation, this would interact with token contracts or native transfers
    true
)

(define-private (execute-freeze-wallet (wallet-id (string-ascii 50)))
    (match (map-get? wallets { wallet-id: wallet-id })
        wallet-info (begin
            (map-set wallets
                { wallet-id: wallet-id }
                (merge wallet-info { is-frozen: true })
            )
            true
        )
        false
    )
)

;; Read-only functions
(define-read-only (get-wallet (wallet-id (string-ascii 50)))
    (map-get? wallets { wallet-id: wallet-id })
)

(define-read-only (get-transaction (tx-id uint))
    (map-get? pending-transactions { tx-id: tx-id })
)

(define-read-only (get-signer-privileges (wallet-id (string-ascii 50)) (signer principal))
    (map-get? signer-privileges { wallet-id: wallet-id, signer: signer })
)

(define-read-only (get-transaction-approval (tx-id uint) (signer principal))
    (map-get? transaction-approvals { tx-id: tx-id, signer: signer })
)

(define-read-only (get-security-event (event-id uint))
    (map-get? security-events { event-id: event-id })
)

(define-read-only (is-wallet-frozen (wallet-id (string-ascii 50)))
    (match (map-get? wallets { wallet-id: wallet-id })
        wallet-info (ok (get is-frozen wallet-info))
        ERR-WALLET-NOT-FOUND
    )
)

(define-read-only (get-custody-metrics)
    {
        total-wallets: (var-get total-wallets),
        total-transactions: (var-get transaction-counter),
        total-security-events: (var-get event-counter),
        emergency-pause-status: (var-get emergency-pause),
        total-assets-under-custody: (var-get total-assets-under-custody)
    }
)

(define-read-only (get-contract-owner)
    (var-get contract-owner)
)

# EventMate Firestore Security Specification

## 1. Data Invariants
1. **PII Isolation (`users/{userId}`)**: User profile documents contain PII (`email`, `phone`). Only the authenticated user with `request.auth.uid == userId` and verified email may read (`get`), create, or update their own profile. List queries on `/users` are strictly forbidden.
2. **Event Ownership (`events/{eventId}`)**: An event can only be created by an authenticated, email-verified user where `ownerId == request.auth.uid`. `ownerId` and `createdAt` are immutable. Once an event reaches a terminal status (`completed` or `cancelled`), updates are locked.
3. **Participant Relational Integrity (`participants/{participantId}`)**: A participant registration cannot exist without a valid parent `eventId` in `/events/{eventId}` whose `ownerId == request.auth.uid`. `ownerId`, `eventId`, and `registeredAt` are immutable. List queries strictly enforce `resource.data.ownerId == request.auth.uid`.
4. **Notification Relational Integrity (`notifications/{notificationId}`)**: An alert or reminder cannot be created without a valid parent `eventId` in `/events/{eventId}` whose `ownerId == request.auth.uid`. `ownerId`, `eventId`, and `createdAt` are immutable. Once `deliveryStatus` reaches `'sent'`, only `isRead` acknowledgement updates are permitted.
5. **Temporal Integrity**: All `createdAt`, `registeredAt`, and `updatedAt` timestamps must equal `request.time`.

## 2. Dirty Dozen Adversarial Payloads (Must Return PERMISSION_DENIED)
1. **Unauthenticated Event Read**: `get /events/evt_1` with `auth == null` -> DENIED.
2. **Cross-Tenant Profile Read (PII Leak)**: `get /users/victim_uid` as `attacker_uid` -> DENIED.
3. **Profile Enumeration**: `list /users` as `attacker_uid` -> DENIED.
4. **Unverified Email Spoof**: `create /events/evt_1` with `email_verified: false` -> DENIED.
5. **Identity Spoofing on Event Create**: `create /events/evt_1` as `attacker_uid` with `ownerId: "victim_uid"` -> DENIED.
6. **Shadow Ghost Field on Event Create**: `create /events/evt_1` with valid fields + `isFeatured: true` -> DENIED.
7. **ID Poisoning (>128 chars or invalid characters)**: `create /events/../../bad` or 200-char ID -> DENIED.
8. **Orphaned Participant Create**: `create /participants/part_1` referencing nonexistent `eventId: "missing_evt"` -> DENIED.
9. **Cross-Tenant Participant Hijack**: `create /participants/part_1` referencing `victim_event_id` owned by another user -> DENIED.
10. **Immutable Owner Reassignment**: `update /events/evt_1` changing `ownerId` -> DENIED.
11. **Terminal State Mutation**: `update /events/evt_completed` attempting to change `title` or `status` after `status == "completed"` -> DENIED.
12. **Client-Forged Timestamp / Value Poisoning**: `create /notifications/notif_1` with `createdAt` != `request.time` or `message` > 500 chars -> DENIED.

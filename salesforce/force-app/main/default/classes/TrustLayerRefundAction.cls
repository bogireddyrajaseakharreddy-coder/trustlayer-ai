/**
 * Sensitive demo: a refund needs human approval in TrustLayer BEFORE anything
 * happens in Salesforce.
 *
 *   1. requestRefund()   -> TrustLayer returns PENDING_APPROVAL (nothing recorded yet)
 *   2. reviewer approves in the TrustLayer dashboard
 *   3. completeRefund()  -> re-reads status, consumes the one-time authorisation and records
 *                           the refund using the APPROVED amount returned by TrustLayer.
 *
 * For the demo the "refund" is a Task on the Case - no money moves.
 */
public with sharing class TrustLayerRefundAction {

    public class RefundRequest {
        @AuraEnabled public String trustLayerRequestId;
        @AuraEnabled public String status;
        @AuraEnabled public String reason;
    }

    public static RefundRequest requestRefund(Id caseId, Decimal amount, String orderRef) {
        TrustLayerClient.Decision d = TrustLayerClient.evaluate(
            'sf_issue_refund', String.valueOf(caseId),
            new Map<String, Object>{ 'case_id' => String.valueOf(caseId), 'amount' => amount, 'order' => orderRef },
            'internal', new List<String>{ 'CONFIDENTIAL' });
        RefundRequest r = new RefundRequest();
        r.trustLayerRequestId = d.requestId;
        r.status = d.status;
        r.reason = d.reason;
        return r;
    }

    /** Returns the created Task Id, or null if TrustLayer has not authorised the refund. */
    public static Id completeRefund(String trustLayerRequestId) {
        TrustLayerClient.Decision current = TrustLayerClient.getStatus(trustLayerRequestId);
        if (!current.isAuthorised()) {
            return null;
        }
        TrustLayerClient.Decision used = TrustLayerClient.consume(trustLayerRequestId);
        if (!used.isConsumed() || used.approvedArguments == null) {
            return null;
        }
        // Use what the reviewer approved, not values supplied again by the caller.
        Map<String, Object> approved = used.approvedArguments;
        Task t = new Task(
            WhatId = (Id) String.valueOf(approved.get('case_id')),
            Subject = 'Refund approved via TrustLayer: ' + String.valueOf(approved.get('amount')),
            Description = 'Order ' + String.valueOf(approved.get('order')) + ' | TrustLayer request ' + trustLayerRequestId,
            Status = 'Completed');
        insert t;
        return t.Id;
    }
}

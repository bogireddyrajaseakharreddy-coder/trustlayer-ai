/**
 * Backs the "TrustLayer" tab: reads TrustLayer stats, recent decisions and pending
 * approvals, and lets a Salesforce user approve or reject as a TrustLayer reviewer.
 * Uses the TrustLayerReviewer Named Credential (reviewer key lives in Setup, not code).
 * The Salesforce user's name is added to every decision reason for the audit trail.
 */
public with sharing class TrustLayerConsoleController {

    @TestVisible
    private static final String ENDPOINT = 'callout:TrustLayerReviewer';
    private static final Pattern APPROVAL_ID = Pattern.compile('^apr_[A-Za-z0-9]{1,40}$');

    /** Returns JSON: {"stats": {...}, "actions": [...], "approvals": [...]} */
    @AuraEnabled
    public static String getOverview() {
        Map<String, Object> out = new Map<String, Object>{
            'stats'     => call('GET', '/v1/stats', null),
            'actions'   => call('GET', '/v1/actions?limit=200', null),
            'approvals' => call('GET', '/v1/approvals?status=PENDING', null)
        };
        return JSON.serialize(out);
    }

    /** verdict is 'approve' or 'reject'. Returns TrustLayer's response as JSON. */
    @AuraEnabled
    public static String decide(String approvalId, String verdict, String reason) {
        if (verdict != 'approve' && verdict != 'reject') {
            throw fail('Unknown decision.');
        }
        if (String.isBlank(approvalId) || !APPROVAL_ID.matcher(approvalId).matches()) {
            throw fail('Invalid approval id.');
        }
        if (verdict == 'reject' && String.isBlank(reason)) {
            throw fail('A reason is required to reject.');
        }
        String fullReason = (String.isBlank(reason) ? '' : reason.trim() + ' ')
            + '[via Salesforce by ' + UserInfo.getName() + ']';
        Object result = call('POST', '/v1/approvals/' + approvalId + '/' + verdict,
                             JSON.serialize(new Map<String, Object>{ 'reason' => fullReason }));
        return JSON.serialize(result);
    }

    private static Object call(String method, String path, String body) {
        HttpRequest req = new HttpRequest();
        req.setEndpoint(ENDPOINT + path);
        req.setMethod(method);
        req.setHeader('Content-Type', 'application/json');
        req.setTimeout(10000);
        if (body != null) {
            req.setBody(body);
        }
        HttpResponse res;
        try {
            res = new Http().send(req);
        } catch (Exception e) {
            throw fail('TrustLayer is not reachable. Start the TrustLayer server and tunnel, then refresh.');
        }
        if (res.getStatusCode() != 200) {
            throw fail('TrustLayer returned HTTP ' + res.getStatusCode() + detail(res.getBody()));
        }
        return JSON.deserializeUntyped(res.getBody());
    }

    private static String detail(String body) {
        try {
            Object d = ((Map<String, Object>) JSON.deserializeUntyped(body)).get('detail');
            return d == null ? '' : ': ' + String.valueOf(d).abbreviate(200);
        } catch (Exception e) {
            return '';
        }
    }

    private static AuraHandledException fail(String message) {
        AuraHandledException e = new AuraHandledException(message);
        e.setMessage(message);
        return e;
    }
}

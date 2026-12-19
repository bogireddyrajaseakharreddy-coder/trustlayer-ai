/**
 * Calls the TrustLayer gateway before a protected Salesforce operation.
 * Secrets live in the "TrustLayer" Named Credential / External Credential - never in code.
 * Any error FAILS CLOSED: the caller gets a DENY decision and must not proceed.
 */
public with sharing class TrustLayerClient {

    @TestVisible
    private static final String ENDPOINT = 'callout:TrustLayer';

    public class Decision {
        @AuraEnabled public String requestId;
        @AuraEnabled public String decision;
        @AuraEnabled public String status;
        @AuraEnabled public String reason;
        @AuraEnabled public String approvalId;
        @AuraEnabled public Integer riskScore;
        @AuraEnabled public Map<String, Object> approvedArguments;

        public Boolean isAuthorised() { return status == 'AUTHORISED'; }
        public Boolean isConsumed()   { return status == 'CONSUMED'; }
        public Boolean isPending()    { return status == 'PENDING_APPROVAL'; }
    }

    /** Ask TrustLayer whether this agent may perform toolName. */
    public static Decision evaluate(String toolName, String resource, Map<String, Object> arguments,
                                    String destination, List<String> dataLabels) {
        Map<String, Object> body = new Map<String, Object>{
            'agent_id'    => System.Label.TrustLayer_Agent_Id,
            'tool_name'   => toolName,
            'resource'    => resource == null ? '' : resource,
            'arguments'   => arguments == null ? new Map<String, Object>() : arguments,
            'destination' => String.isBlank(destination) ? 'internal' : destination,
            'data_labels' => dataLabels == null ? new List<String>() : dataLabels
        };
        HttpRequest req = baseRequest('POST', '/v1/actions');
        req.setBody(JSON.serialize(body));
        return send(req);
    }

    /** Current status of an earlier request (e.g. after a reviewer approved it). */
    public static Decision getStatus(String requestId) {
        return send(baseRequest('GET', '/v1/agent/actions/' + EncodingUtil.urlEncode(requestId, 'UTF-8')));
    }

    /** One-time use of an AUTHORISED decision. Only proceed if the result isConsumed(). */
    public static Decision consume(String requestId) {
        HttpRequest req = baseRequest('POST', '/v1/agent/actions/' + EncodingUtil.urlEncode(requestId, 'UTF-8') + '/consume');
        req.setBody('{}');
        return send(req);
    }

    private static HttpRequest baseRequest(String method, String path) {
        HttpRequest req = new HttpRequest();
        req.setEndpoint(ENDPOINT + path);
        req.setMethod(method);
        req.setHeader('Content-Type', 'application/json');
        req.setTimeout(10000);
        return req;
    }

    private static Decision send(HttpRequest req) {
        try {
            HttpResponse res = new Http().send(req);
            if (res.getStatusCode() == 200) {
                return parse(res.getBody());
            }
            return failClosed('TrustLayer returned HTTP ' + res.getStatusCode());
        } catch (Exception e) {
            return failClosed('TrustLayer unreachable: ' + e.getTypeName());
        }
    }

    @TestVisible
    private static Decision parse(String body) {
        Map<String, Object> m = (Map<String, Object>) JSON.deserializeUntyped(body);
        Decision d = new Decision();
        d.requestId  = (String) m.get('request_id');
        d.decision   = (String) m.get('decision');
        d.status     = (String) m.get('status');
        d.reason     = (String) m.get('reason');
        d.approvalId = (String) m.get('approval_id');
        Object risk  = m.get('risk_score');
        d.riskScore  = risk == null ? null : Integer.valueOf(risk);
        Object args  = m.get('approved_arguments');
        d.approvedArguments = args == null ? null : (Map<String, Object>) args;
        return d;
    }

    @TestVisible
    private static Decision failClosed(String reason) {
        Decision d = new Decision();
        d.decision = 'DENY';
        d.status = 'DENIED';
        d.reason = reason + ' (fail closed)';
        return d;
    }
}

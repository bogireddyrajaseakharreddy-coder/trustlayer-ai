@IsTest
private class TrustLayerClientTest {

    /** Returns queued responses in order. */
    private class SequenceMock implements HttpCalloutMock {
        private List<HttpResponse> responses = new List<HttpResponse>();
        public List<HttpRequest> requests = new List<HttpRequest>();
        SequenceMock add(Integer code, String body) {
            HttpResponse r = new HttpResponse();
            r.setStatusCode(code);
            r.setBody(body);
            responses.add(r);
            return this;
        }
        public HttpResponse respond(HttpRequest req) {
            requests.add(req);
            return responses.remove(0);
        }
    }

    private class ThrowingMock implements HttpCalloutMock {
        public HttpResponse respond(HttpRequest req) { throw new CalloutException('down'); }
    }

    private static TrustLayerCaseAction.Input caseInput() {
        TrustLayerCaseAction.Input i = new TrustLayerCaseAction.Input();
        i.subject = 'Cannot log in';
        i.description = 'Synthetic test case';
        return i;
    }

    @IsTest static void allowCreatesCaseAfterConsume() {
        SequenceMock mock = new SequenceMock()
            .add(200, '{"request_id":"req_1","decision":"ALLOW","status":"AUTHORISED","reason":"ok","risk_score":10}')
            .add(200, '{"request_id":"req_1","decision":"ALLOW","status":"CONSUMED","approved_arguments":{}}');
        Test.setMock(HttpCalloutMock.class, mock);
        Test.startTest();
        List<TrustLayerCaseAction.Output> out = TrustLayerCaseAction.createCases(new List<TrustLayerCaseAction.Input>{ caseInput() });
        Test.stopTest();
        Assert.areEqual('CREATED', out[0].outcome);
        Assert.isNotNull(out[0].caseId);
        Assert.areEqual(1, [SELECT COUNT() FROM Case]);
        Assert.isTrue(mock.requests[0].getEndpoint().endsWith('/v1/actions'));
    }

    @IsTest static void denyCreatesNothing() {
        Test.setMock(HttpCalloutMock.class, new SequenceMock()
            .add(200, '{"request_id":"req_2","decision":"DENY","status":"DENIED","reason":"no policy"}'));
        Test.startTest();
        List<TrustLayerCaseAction.Output> out = TrustLayerCaseAction.createCases(new List<TrustLayerCaseAction.Input>{ caseInput() });
        Test.stopTest();
        Assert.areEqual('BLOCKED', out[0].outcome);
        Assert.areEqual(0, [SELECT COUNT() FROM Case]);
    }

    @IsTest static void pendingCreatesNothing() {
        Test.setMock(HttpCalloutMock.class, new SequenceMock()
            .add(200, '{"request_id":"req_3","decision":"REQUIRE_APPROVAL","status":"PENDING_APPROVAL","approval_id":"apr_1"}'));
        Test.startTest();
        List<TrustLayerCaseAction.Output> out = TrustLayerCaseAction.createCases(new List<TrustLayerCaseAction.Input>{ caseInput() });
        Test.stopTest();
        Assert.areEqual('PENDING_APPROVAL', out[0].outcome);
        Assert.areEqual(0, [SELECT COUNT() FROM Case]);
    }

    @IsTest static void serverErrorFailsClosed() {
        Test.setMock(HttpCalloutMock.class, new SequenceMock().add(500, '{"detail":"internal error"}'));
        Test.startTest();
        TrustLayerClient.Decision d = TrustLayerClient.evaluate('sf_create_case', 'Case', null, null, null);
        Test.stopTest();
        Assert.areEqual('DENY', d.decision);
        Assert.isFalse(d.isAuthorised());
    }

    @IsTest static void calloutExceptionFailsClosed() {
        Test.setMock(HttpCalloutMock.class, new ThrowingMock());
        Test.startTest();
        List<TrustLayerCaseAction.Output> out = TrustLayerCaseAction.createCases(new List<TrustLayerCaseAction.Input>{ caseInput() });
        Test.stopTest();
        Assert.areEqual('BLOCKED', out[0].outcome);
        Assert.areEqual(0, [SELECT COUNT() FROM Case]);
    }

    @IsTest static void refundUsesApprovedAmount() {
        Case c = new Case(Subject = 'Refund demo');
        insert c;
        String approved = '{"request_id":"req_4","decision":"REQUIRE_APPROVAL","status":"CONSUMED",'
            + '"approved_arguments":{"case_id":"' + c.Id + '","amount":42,"order":"ORD-9"}}';
        Test.setMock(HttpCalloutMock.class, new SequenceMock()
            .add(200, '{"request_id":"req_4","decision":"REQUIRE_APPROVAL","status":"AUTHORISED"}')
            .add(200, approved));
        Test.startTest();
        Id taskId = TrustLayerRefundAction.completeRefund('req_4');
        Test.stopTest();
        Task t = [SELECT Subject, WhatId FROM Task WHERE Id = :taskId];
        Assert.isTrue(t.Subject.endsWith('42'));
        Assert.areEqual(c.Id, t.WhatId);
    }

    @IsTest static void refundNotAuthorisedDoesNothing() {
        Test.setMock(HttpCalloutMock.class, new SequenceMock()
            .add(200, '{"request_id":"req_5","decision":"REQUIRE_APPROVAL","status":"PENDING_APPROVAL"}'));
        Test.startTest();
        Id taskId = TrustLayerRefundAction.completeRefund('req_5');
        Test.stopTest();
        Assert.isNull(taskId);
        Assert.areEqual(0, [SELECT COUNT() FROM Task]);
    }

    @IsTest static void requestRefundReturnsPending() {
        Case c = new Case(Subject = 'Refund demo');
        insert c;
        Test.setMock(HttpCalloutMock.class, new SequenceMock()
            .add(200, '{"request_id":"req_6","decision":"REQUIRE_APPROVAL","status":"PENDING_APPROVAL","approval_id":"apr_6"}'));
        Test.startTest();
        TrustLayerRefundAction.RefundRequest r = TrustLayerRefundAction.requestRefund(c.Id, 42, 'ORD-9');
        Test.stopTest();
        Assert.areEqual('PENDING_APPROVAL', r.status);
        Assert.areEqual('req_6', r.trustLayerRequestId);
    }
}

@IsTest
private class TrustLayerConsoleControllerTest {

    private class RouteMock implements HttpCalloutMock {
        Integer status;
        RouteMock(Integer status) { this.status = status; }
        public List<HttpRequest> requests = new List<HttpRequest>();
        public HttpResponse respond(HttpRequest req) {
            requests.add(req);
            HttpResponse r = new HttpResponse();
            r.setStatusCode(status);
            String ep = req.getEndpoint();
            if (status != 200) {
                r.setBody('{"detail":"missing or invalid X-API-Key"}');
            } else if (ep.endsWith('/v1/stats')) {
                r.setBody('{"total":3,"allowed":1,"denied":1,"awaiting_approval":1,"executed":1}');
            } else if (ep.contains('/v1/actions')) {
                r.setBody('[{"id":"req_1","tool_name":"sf_create_case","decision":"ALLOW","status":"CONSUMED","risk_score":10,"risk_level":"LOW","created_at":1797700000}]');
            } else if (ep.contains('/v1/approvals?')) {
                r.setBody('[{"id":"apr_1","action_request_id":"req_2","expires_at":1797700900,"action":{"tool_name":"sf_issue_refund","input_summary":"refund","risk_score":90,"risk_level":"HIGH","reason":"High-risk"}}]');
            } else {
                r.setBody('{"request_id":"req_2","status":"AUTHORISED","decision":"REQUIRE_APPROVAL"}');
            }
            return r;
        }
    }

    private class ThrowingMock implements HttpCalloutMock {
        public HttpResponse respond(HttpRequest req) { throw new CalloutException('down'); }
    }

    @IsTest static void overviewReturnsAllSections() {
        Test.setMock(HttpCalloutMock.class, new RouteMock(200));
        Test.startTest();
        Map<String, Object> data = (Map<String, Object>) JSON.deserializeUntyped(TrustLayerConsoleController.getOverview());
        Test.stopTest();
        Assert.areEqual(3, ((Map<String, Object>) data.get('stats')).get('total'));
        Assert.areEqual(1, ((List<Object>) data.get('actions')).size());
        Assert.areEqual(1, ((List<Object>) data.get('approvals')).size());
    }

    @IsTest static void approveAddsSalesforceUserToReason() {
        RouteMock mock = new RouteMock(200);
        Test.setMock(HttpCalloutMock.class, mock);
        Test.startTest();
        Map<String, Object> r = (Map<String, Object>) JSON.deserializeUntyped(
            TrustLayerConsoleController.decide('apr_1', 'approve', 'looks fine'));
        Test.stopTest();
        Assert.areEqual('AUTHORISED', r.get('status'));
        HttpRequest sent = mock.requests[0];
        Assert.isTrue(sent.getEndpoint().endsWith('/v1/approvals/apr_1/approve'));
        Assert.isTrue(sent.getBody().contains('via Salesforce by ' + UserInfo.getName()));
    }

    @IsTest static void rejectNeedsReason() {
        Test.setMock(HttpCalloutMock.class, new RouteMock(200));
        try {
            TrustLayerConsoleController.decide('apr_1', 'reject', '  ');
            Assert.fail('expected exception');
        } catch (AuraHandledException e) {
            Assert.isTrue(e.getMessage().contains('reason'));
        }
    }

    @IsTest static void invalidInputsRejected() {
        Test.setMock(HttpCalloutMock.class, new RouteMock(200));
        for (List<String> bad : new List<List<String>>{
                new List<String>{ '../v1/agents', 'approve' },
                new List<String>{ 'apr_1', 'delete' } }) {
            try {
                TrustLayerConsoleController.decide(bad[0], bad[1], 'x');
                Assert.fail('expected exception');
            } catch (AuraHandledException e) {
                Assert.isNotNull(e.getMessage());
            }
        }
    }

    @IsTest static void httpErrorIsReported() {
        Test.setMock(HttpCalloutMock.class, new RouteMock(401));
        try {
            TrustLayerConsoleController.getOverview();
            Assert.fail('expected exception');
        } catch (AuraHandledException e) {
            Assert.isTrue(e.getMessage().contains('401'));
            Assert.isTrue(e.getMessage().contains('invalid X-API-Key'));
        }
    }

    @IsTest static void unreachableServerIsReported() {
        Test.setMock(HttpCalloutMock.class, new ThrowingMock());
        try {
            TrustLayerConsoleController.getOverview();
            Assert.fail('expected exception');
        } catch (AuraHandledException e) {
            Assert.isTrue(e.getMessage().contains('not reachable'));
        }
    }
}

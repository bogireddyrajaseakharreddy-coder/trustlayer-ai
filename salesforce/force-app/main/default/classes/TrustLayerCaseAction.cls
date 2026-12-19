/**
 * Low-risk demo: create a Case only after TrustLayer returns ALLOW and the
 * one-time authorisation is consumed. Usable from Flow or an Agentforce action.
 */
public with sharing class TrustLayerCaseAction {

    public class Input {
        @InvocableVariable(label='Subject' required=true) public String subject;
        @InvocableVariable(label='Description') public String description;
        @InvocableVariable(label='Data label (PUBLIC/INTERNAL/CONFIDENTIAL/RESTRICTED)') public String dataLabel;
    }

    public class Output {
        @InvocableVariable public String outcome;      // CREATED | PENDING_APPROVAL | BLOCKED
        @InvocableVariable public Id caseId;
        @InvocableVariable public String trustLayerRequestId;
        @InvocableVariable public String reason;
    }

    @InvocableMethod(label='Create Case through TrustLayer' callout=true
                     description='Checks the TrustLayer policy gateway before creating a Case')
    public static List<Output> createCases(List<Input> inputs) {
        List<Output> results = new List<Output>();
        List<Case> toInsert = new List<Case>();
        Map<Integer, Integer> caseIndexByResult = new Map<Integer, Integer>();

        // All callouts first (Apex does not allow callouts after uncommitted DML).
        for (Input inp : inputs) {
            Output out = new Output();
            List<String> labels = String.isBlank(inp.dataLabel) ? new List<String>{ 'INTERNAL' }
                                                                 : new List<String>{ inp.dataLabel.toUpperCase() };
            TrustLayerClient.Decision d = TrustLayerClient.evaluate(
                'sf_create_case', 'Case',
                new Map<String, Object>{ 'subject' => inp.subject, 'description' => inp.description },
                'internal', labels);
            out.trustLayerRequestId = d.requestId;
            out.reason = d.reason;

            if (d.isAuthorised()) {
                TrustLayerClient.Decision used = TrustLayerClient.consume(d.requestId);
                if (used.isConsumed()) {
                    caseIndexByResult.put(results.size(), toInsert.size());
                    toInsert.add(new Case(Subject = inp.subject, Description = inp.description, Origin = 'Web'));
                    out.outcome = 'CREATED';
                } else {
                    out.outcome = 'BLOCKED';
                    out.reason = used.reason;
                }
            } else if (d.isPending()) {
                out.outcome = 'PENDING_APPROVAL';
            } else {
                out.outcome = 'BLOCKED';
            }
            results.add(out);
        }

        if (!toInsert.isEmpty()) {
            insert toInsert;
            for (Integer resultIdx : caseIndexByResult.keySet()) {
                results[resultIdx].caseId = toInsert[caseIndexByResult.get(resultIdx)].Id;
            }
        }
        return results;
    }
}

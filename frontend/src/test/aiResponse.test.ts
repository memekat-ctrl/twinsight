import { expect, it } from "vitest";
import { splitAIResponse } from "../pages/network/aiResponse";
it("separates the two AI sections", () => {
 expect(splitAIResponse("EXPLANATION:\nPolicy 40 denied the flow.\nREMEDIATION:\nReview the intended access.")).toEqual({ explanation: "Policy 40 denied the flow.", remediation: "Review the intended access." });
});
it("accepts the previous heading format without using preset advice", () => {
 expect(splitAIResponse("What happened: Policy denied access. Suggested remediation: Check the requirement.")).toEqual({ explanation: "Policy denied access.", remediation: "Check the requirement." });
});
it("does not invent remediation if the AI omits that section", () => {
 expect(splitAIResponse("Not enough evidence.")).toEqual({ explanation: "Not enough evidence.", remediation: null });
});

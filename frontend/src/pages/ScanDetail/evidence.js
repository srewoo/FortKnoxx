// What each evidence level means, strongest first. The server decides the level.
export const EVIDENCE = {
  proven: { label: "Proven", text: "The effect was seen: for example, another user's data came back or a key was accepted." },
  tested: { label: "Tested live", text: "A request to the running application showed this behaviour." },
  traced: { label: "Traced in code", text: "The code was followed from the input, or from your code, to the dangerous place." },
  matched: { label: "Rule match", text: "A rule or a known vulnerability fits. Nothing more has been checked." },
};

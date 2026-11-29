export type DecisionRequest = {
  input: { role?: string; type?: string; name?: string; arguments?: string; status?: string; output?: string }[];
  questions: { name: string; type: string }[];
};

export function decisionAnswers(request: DecisionRequest, predicates: Record<string, number> = {}) {
  return request.questions.map(({ type, name }) => {
    if (type === "score") return {
      type, name, score: 0, confidence: 1,
      probabilities: [1, 0, 0, 0, 0].map((probability, value) => ({ value, probability })),
    };
    if (type === "choice") return { type, name, choice: "read_only", confidence: 1 };
    return { type, name, probability: predicates[name] ?? 0 };
  });
}

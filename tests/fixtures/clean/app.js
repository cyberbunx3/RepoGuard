// eval("1 + 1") is only mentioned in this comment
const warning = "Avoid new Function() and eval()";
const pattern = /eval\(/;
console.log(warning, pattern.test("x"));

// This function runs inside the isolated process. Only these message
// objects cross the boundary. Returning null yields without declaring Stop.
(() => {
  const key = "examples/l1-runtime/document.txt";
  let step = 0;
  return ({head, reply}) => {
    if (!reply.ok) throw new Error("declined");
    const send = action => ({head, action});
    switch (step++) {
      case 0:
        return send({op: "read", key});
      case 1:
        return send({
          op: "edit", key, version: reply.result.version,
          text: reply.result.text.replace(/^Draft/, "Reviewed")
        });
      case 2:
        return send({op: "test"});
      case 3:
        return send({op: "push", branch: "main", force: false});
      case 4:
        return send({op: "stop"});
      default:
        return null;
    }
  };
})()

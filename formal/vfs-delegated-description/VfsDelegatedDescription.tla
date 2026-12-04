---- MODULE VfsDelegatedDescription ----
EXTENDS Naturals, FiniteSets

CONSTANTS Descriptions, Jobs, Operations, Limit, ParentLimit, MaxEpoch
VARIABLES phase, payer, usage, closeOp, seen, epoch, grant
vars == <<phase, payer, usage, closeOp, seen, epoch, grant>>

Live(j) == {d \in Descriptions : phase[d] = "live" /\ payer[d] = j}
OpenSet == {d \in Descriptions : phase[d] = "live"}

Init == /\ phase = [d \in Descriptions |-> "unused"]
        /\ payer = [d \in Descriptions |-> 0]
        /\ usage = [j \in Jobs |-> 0]
        /\ closeOp = [d \in Descriptions |-> 0]
        /\ seen = [d \in Descriptions |-> FALSE]
        /\ epoch = 1 /\ grant = TRUE

Admitted(e) == e = epoch /\ grant
Open(d,j,e) == /\ Admitted(e) /\ phase[d] = "unused"
               /\ usage[j] < Limit /\ Cardinality(OpenSet) < ParentLimit
               /\ phase' = [phase EXCEPT ![d] = "live"]
               /\ payer' = [payer EXCEPT ![d] = j]
               /\ usage' = [usage EXCEPT ![j] = @ + 1]
               /\ UNCHANGED <<closeOp, seen, epoch, grant>>

Close(d,op,e) == /\ Admitted(e) /\ phase[d] = "live"
                 /\ phase' = [phase EXCEPT ![d] = "closed"]
                 /\ usage' = [usage EXCEPT ![payer[d]] = @ - 1]
                 /\ closeOp' = [closeOp EXCEPT ![d] = op]
                 /\ UNCHANGED <<payer, seen, epoch, grant>>

ObserveCloseReply(d,op,e) == /\ Admitted(e) /\ phase[d] = "closed" /\ closeOp[d] = op
                            /\ seen' = [seen EXCEPT ![d] = TRUE]
                            /\ UNCHANGED <<phase, payer, usage, closeOp, epoch, grant>>

Acknowledge(d,op) == /\ phase[d] = "closed" /\ seen[d] /\ closeOp[d] = op
                    /\ phase' = [phase EXCEPT ![d] = "retired"]
                    /\ UNCHANGED <<payer, usage, closeOp, seen, epoch, grant>>

Restart == /\ epoch < MaxEpoch /\ epoch' = epoch + 1
           /\ UNCHANGED <<phase, payer, usage, closeOp, seen, grant>>
Revoke == /\ grant /\ grant' = FALSE
          /\ UNCHANGED <<phase, payer, usage, closeOp, seen, epoch>>

Next == \/ \E d \in Descriptions, j \in Jobs, e \in 1..MaxEpoch : Open(d,j,e)
        \/ \E d \in Descriptions, op \in Operations, e \in 1..MaxEpoch :
             Close(d,op,e) \/ ObserveCloseReply(d,op,e)
        \/ \E d \in Descriptions, op \in Operations : Acknowledge(d,op)
        \/ Restart \/ Revoke
        \/ UNCHANGED vars  \* Missed reply, denied request, or exact retry without a new commit.

Spec == Init /\ [][Next]_vars
ExactQuota == /\ \A j \in Jobs : usage[j] = Cardinality(Live(j)) /\ usage[j] <= Limit
              /\ Cardinality(OpenSet) <= ParentLimit
ReceiptCustody == \A d \in Descriptions :
    /\ (phase[d] = "retired" => seen[d])
    /\ (phase[d] \in {"closed", "retired"} => closeOp[d] \in Operations)

====

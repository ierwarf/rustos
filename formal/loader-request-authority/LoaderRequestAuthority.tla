------------------------ MODULE LoaderRequestAuthority ------------------------
EXTENDS Naturals

(*******************************************************************************
Models the privileged loader request from service ingress through the terminal
ring0 commit. A PID is not authority: SPAWN_EXEC is admitted only for the
current rootd, initd, or sessiond endpoint owner, while EXEC_TARGET is a
self-exec request from the target process validated by a one-shot Ring 0
`exec_ticket` (standalone procd is retired). The exact role (or live
`exec_ticket` for self-exec) is revalidated after the potentially long
image-load window, so service restart, revoke, or ticket invalidation fails
closed.
*******************************************************************************)

Roles == {"none", "rootd", "initd", "sessiond", "self"}
Ops == {"spawn", "exec"}
Phases == {"received", "loading", "committed", "denied"}

VARIABLES op, role, roleLive, execTicketValid, admitted, phase, loaderEpoch

vars == <<op, role, roleLive, execTicketValid, admitted, phase, loaderEpoch>>

RoleAllows(requestOp, requesterRole) ==
    \/ /\ requestOp = "spawn"
       /\ requesterRole \in {"rootd", "initd", "sessiond"}
    \/ /\ requestOp = "exec"
       /\ requesterRole = "self"

Authorized(requestOp, requesterRole, ticketValid) ==
    /\ RoleAllows(requestOp, requesterRole)
    /\ (requestOp = "exec" => ticketValid)

Init ==
    /\ op \in Ops
    /\ role \in Roles
    /\ roleLive = TRUE
    /\ execTicketValid \in BOOLEAN
    /\ admitted = FALSE
    /\ phase = "received"
    /\ loaderEpoch = 0

Admit ==
    /\ phase = "received"
    /\ roleLive
    /\ Authorized(op, role, execTicketValid)
    /\ admitted' = TRUE
    /\ phase' = "loading"
    /\ UNCHANGED <<op, role, roleLive, execTicketValid, loaderEpoch>>

RejectIngress ==
    /\ phase = "received"
    /\ ~Authorized(op, role, execTicketValid)
    /\ phase' = "denied"
    /\ UNCHANGED <<op, role, roleLive, execTicketValid, admitted, loaderEpoch>>

RestartLoader ==
    /\ phase = "loading"
    /\ loaderEpoch = 0
    /\ loaderEpoch' = 1
    /\ UNCHANGED <<op, role, roleLive, execTicketValid, admitted, phase>>

RevokeRoleDuringLoad ==
    /\ phase = "loading"
    /\ roleLive
    /\ roleLive' = FALSE
    /\ UNCHANGED <<op, role, execTicketValid, admitted, phase, loaderEpoch>>

InvalidateExecTicketDuringLoad ==
    /\ phase = "loading"
    /\ op = "exec"
    /\ execTicketValid
    /\ execTicketValid' = FALSE
    /\ UNCHANGED <<op, role, roleLive, admitted, phase, loaderEpoch>>

Commit ==
    /\ phase = "loading"
    /\ admitted
    /\ roleLive
    /\ Authorized(op, role, execTicketValid)
    /\ phase' = "committed"
    /\ UNCHANGED <<op, role, roleLive, execTicketValid, admitted, loaderEpoch>>

RejectCommit ==
    /\ phase = "loading"
    /\ (~roleLive \/ ~Authorized(op, role, execTicketValid))
    /\ phase' = "denied"
    /\ UNCHANGED <<op, role, roleLive, execTicketValid, admitted, loaderEpoch>>

Next ==
    Admit
    \/ RejectIngress
    \/ RestartLoader
    \/ RevokeRoleDuringLoad
    \/ InvalidateExecTicketDuringLoad
    \/ Commit
    \/ RejectCommit

TypeOK ==
    /\ op \in Ops
    /\ role \in Roles
    /\ roleLive \in BOOLEAN
    /\ execTicketValid \in BOOLEAN
    /\ admitted \in BOOLEAN
    /\ phase \in Phases
    /\ loaderEpoch \in 0..1

CommittedHasExactLiveRole ==
    phase = "committed" =>
        admitted /\ roleLive /\ Authorized(op, role, execTicketValid)

LoadingWasAuthorized ==
    phase = "loading" => admitted /\ RoleAllows(op, role)

ForeignNeverCommits ==
    ~RoleAllows(op, role) => phase # "committed"

RevokedRoleNeverCommits ==
    (~roleLive \/ (op = "exec" /\ ~execTicketValid)) => phase # "committed"

Spec == Init /\ [][Next]_vars
=============================================================================

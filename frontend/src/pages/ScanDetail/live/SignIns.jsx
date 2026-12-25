import { CheckCircle2, CircleDashed, XCircle } from "lucide-react";
import { Block, NOT_RECORDED, Shown, said } from "./parts";

// "unverified" is neither a success nor a wrong password: nothing showed who was signed in.
const STATES = {
  verified: { label: "Signed in", icon: CheckCircle2, className: "text-green-700 dark:text-green-400" },
  unverified: { label: "Sign-in not confirmed", icon: CircleDashed, className: "text-amber-700 dark:text-amber-400" },
  failed: { label: "Sign-in failed", icon: XCircle, className: "text-destructive" },
};

export const signInLabel = (state) => STATES[state]?.label ?? said(state);

export default function SignIns({ access }) {
  const users = access?.identities;
  const skipped = access?.skipped_tests ?? [];
  return (
    <Block testId="run-sign-ins" title="Test users" description="Whether each saved test user was shown to be signed in. Tests that need a user who was not are skipped.">
      {!users && <p className="text-sm text-muted-foreground">{NOT_RECORDED} for this scan.</p>}
      {users?.length === 0 && <p className="text-sm text-muted-foreground">This run used no test users.</p>}
      {users?.length > 0 && (
        <ul className="space-y-2 text-sm">
          {users.map((user) => {
            const state = STATES[user.login_state];
            const Icon = state?.icon ?? CircleDashed;
            return (
              <li key={user.name} data-testid="run-sign-in">
                <span className={`inline-flex items-center gap-1 font-medium ${state?.className ?? "text-muted-foreground"}`}>
                  <Icon className="h-4 w-4" />{signInLabel(user.login_state)}
                </span>
                <span>: {said(user.name)}</span>
                {user.reason && <span className="block text-muted-foreground">{user.reason}</span>}
              </li>
            );
          })}
        </ul>
      )}
      {skipped.length > 0 && (
        <div className="text-sm">
          <p className="font-medium">Tests skipped because of a sign-in</p>
          <ul className="list-disc pl-5 text-muted-foreground">
            {skipped.map((item, index) => <li key={`${index}-${item.test}`}><span className="font-mono">{said(item.test)}</span>: {said(item.reason)}</li>)}
          </ul>
          <Shown list={skipped} total={access?.totals?.skipped_tests} />
        </div>
      )}
    </Block>
  );
}

# Firebase: close the open rules

Like Supabase, Firebase lets the browser talk to the database directly, so the security rules are the only access control. The AI-generated default, or the "just make it work" rule, is `if true`, which opens the whole database to the internet. Open write rules are worse than open read: strangers can delete your data, plant content, and run up the bill.

## Firestore and Storage (the rules DSL)

Open (what the scanner flags):
```
match /{document=**} {
  allow read, write: if true;      // anyone, no sign-in
}
```

Default-deny, then grant narrowly:
```
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    // deny everything by default
    match /{document=**} { allow read, write: if false; }

    // a user can read and write only their own profile
    match /profiles/{uid} {
      allow read, write: if request.auth != null && request.auth.uid == uid;
    }

    // a signed-in user can read posts, only the author can change them
    match /posts/{postId} {
      allow read: if request.auth != null;
      allow create: if request.auth != null && request.resource.data.authorId == request.auth.uid;
      allow update, delete: if request.auth != null && resource.data.authorId == request.auth.uid;
    }
  }
}
```

Storage follows the same shape under `service firebase.storage`; scope each path to `request.auth.uid`.

Note: `if request.auth != null` means "any signed-in user", which is fine for shared data but not for private data; add an ownership check for anything per-user.

## Realtime Database (JSON rules)

Open (flagged):
```json
{ "rules": { ".read": true, ".write": true } }
```

Default-deny, grant per path:
```json
{
  "rules": {
    ".read": false,
    ".write": false,
    "users": {
      "$uid": {
        ".read": "auth != null && auth.uid == $uid",
        ".write": "auth != null && auth.uid == $uid"
      }
    }
  }
}
```

## Deploy and verify

Deploy rules with `firebase deploy --only firestore:rules,storage,database`. Then use the Rules Playground in the Firebase console to confirm an unauthenticated read and a cross-user write are both denied.

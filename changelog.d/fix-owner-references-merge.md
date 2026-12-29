section: Fixed

- **Strategic merge patch merges ownerReferences by uid**: A strategic merge patch that added an owner reference replaced the whole ownerReferences list, because ownerReferences had no merge key. The garbage collector conformance test patches half of a ReplicationController's pods to add a second owner. Those pods lost their original controller owner, were later released by the second owner because their labels did not match its selector, and were then deleted with the first controller, so the test saw 0 pods instead of 50. Strategic merge now merges ownerReferences by uid.

# Review and Revision

- [Review and Revision](#review-and-revision)
  - [Parts which need clarification](#parts-which-need-clarification)
    - [*The workflow of LSMs*](#the-workflow-of-lsms)
    - [*Integrity lattice*](#integrity-lattice)
    - [*Threat model*](#threat-model)
  - [Breadth of the research](#breadth-of-the-research)
  - [False positives and false negatives](#false-positives-and-false-negatives)
  - [Real-world application impact](#real-world-application-impact)

## Parts which need clarification

### *The workflow of LSMs*

> Reviewer 1: Section 5.6, when endorsing the explicit information flow violation,
it's unclear how the "security data assigned by LSM on resource creation"
could be securely collected and stored, so that they can be compared
with the security data received by hook functions at runtime for the
endorsement. Suppose that there is already such a way to securely store
and retrieve these assigned security data, why does the current LSM
still store these data to the (untrusted) kernel resource data structures,
at the risk that they might be tampered with?

Adding a short paragraph to explicitly explain the workflow.

### *Integrity lattice*

> Reviewer 1: Fig 7. (a), it's a little tricky and ad-hoc to differentiate "input" and
"external". Given that they are both from the "untrusted kernel", why are
they assigned with different integrity levels?

> Reviewer 1: Fig. 7 (c), why is the multi-purpose data of a lower integrity level?
What's the intuition here? Are there any concrete examples of such
multi-purpose data? A related question is that in Table 1, it's a bit
difficult to imagine the information flow violation between e.g., "op" and
"sub" - their integrity levels are not comparable according to Fig. 7, a
concrete example of such a violation will be helpful here.

Clarification on the two minor problems in Section 6.1.

### *Threat model*

> Reviewer 1: The threat model explicitly excludes the "the exploitation of LSM execution through kernel memory errors", however, on the other hand, the paper assumes that the kernel data is untrusted as input to the LSM, e.g., it may be maliciously manipulated through the exploitation of kernel vulnerabilities. These assumptions are kind of conflicting, because as a kernel component, LSM currently runs in the same space as the kernel, in other words, if there is a possibility that the kernel data could be corrupted, so for the LSM execution. This renders the threat model of this paper less realistic, e.g., even with the endorsement and vetting mechanisms, an attacker capable of compromising kernel data could also potentially compromise the LSM execution to directly invalidate these defenses.

> Reviewer 2: The threat model is not very convincing to me. How can an attacker tamper with the input data to LSM that is stored in the kernel?
> Finally, I am not sure how realistic the threat model is. I do not quite follow why assuming that the kernel data structures cannot be tampered with by an attacker is considered risky. How can an attacker tamper with the input data to LSM that is stored in the kernel? If an attacker can tamper with kernel data integrity then the entire system can be compromised very easily. Maybe I am missing something here?

Maybe we need some explicit clarification on the concerns mentioned above.

## Breadth of the research

> Reviewer 2: The scope of the problem (i.e., limited to LSMs) seems a bit narrow to me. It appears that this approach could potentially be applicable to other security policy enforcement systems, such as customizable reference monitors. However, it is not clear how effectively the concept of relaxed non-interference can be utilized in those settings.

Adding the XServer analysis back to the table? Maybe even more (Wayland, etc.)?

## False positives and false negatives

> Reviewer 1: Another relevant issue is the lack of a systematic analysis of the possible false positives and negatives of the proposed "relaxed noninterference" (Def. 5.2). There are some descriptions of false positives scattered through the paper, but they may not be comprehensive or related to the noninterference definition (e.g., section 8.2 mentions FPs related to static analysis imprecision). Are all the endorsements for the real valid information flow violations? Or are some of them used to simply address the false positives? I suggest the paper to make a better clarification about it. Moreover, it is unclear whether there are false negatives as well, for which the paper should also discuss.

> Reviewer 2: Resolving potential false positives requires significant manual effort, which reduces the usefulness of the reported issues.
> The potential of false negatives introduced due to the relaxed notion of non-interference is not clearly explained.
> Balancing false positives and false negatives is a major challenge in this field. I am uncertain about the extent to which relaxed non-interference can effectively address this challenge. It raises the question of whether relaxed non-interference can potentially lead to false negatives.

Both reviewers expressed their concern on false positives and false negatives.

Maybe we didn't make it super clear, but relaxed noninterference was to address the false positive problem. Reviewer 2 thinks that the false positive resolution "requires significant manual effort", which should be addressed the generic rule stated in the relaxed noninterference definition. One improvement I can thinks of is evaluating the remaining false positives left after the relaxed noninterference is in place.

We did not discuss false negatives at all throughout the paper. I think we should extend on this topic from the soundness promises of the information flow analysis.

## Real-world application impact

> Reviewer 1: The security impact of the identified information flow violation is also unclear in general. For example, how likely will the kernel input to LSM be maliciously modified to bypass the authorization? I think it will be helpful if the paper can have a more systematic survey of the real world end-to-end attacks to tamper the LSM authorization. Furthermore, it will also be valuable to get some feedbacks from the kernel/LSM developers regarding the violations and proposed endorsements and vetting. Though the pathname related issue has been reported, it is a specific one and the majority of the found issues haven't been covered. Without a clear understanding of the security benefits that the endorsements might bring in, it could be difficult to deploy them in the production kernels especially when considering the non-negligible performance overhead as shown in Table 4.

Finding some CVEs and explain their correlation with the found information flow violations. It would be nice if we can find existing CVEs that are explicitly caused by the flow violations, which would make a good argument on the whole research.

Some potentially helpful CVE links:
- [CVE-2020-14386](https://www.cvedetails.com/cve/CVE-2020-14386/)
- [CVE-2021-34866](https://www.cvedetails.com/cve/CVE-2021-34866/)

## SELinux


### Subject Lookup

|Hook Function                      |     Gap Flow      |
|-----------------------------------|-------------------| 
| selinux_netlink_send              | external->monitor |                         
| selinux_file_ioctl                | external->monitor |
| selinux_inode_permission          | external->monitor |
| selinux_socket_getpeername        | external->monitor |
| selinux_file_receive              | external->monitor |
| selinux_inode_rename              | external->monitor |
| selinux_shm_shmat                 | external->monitor |
| selinux_task_getpgid              | external->monitor |
| selinux_kernel_act_as             | external->monitor |
| selinux_inode_symlink             | external->monitor |
| selinux_mmap_file                 | external->monitor |
| selinux_task_getsid               | external->monitor |
| selinux_sem_alloc_security        | external->monitor |
| selinux_set_mnt_opts              | external->monitor |
| selinux_shm_associate             | external->monitor |
| selinux_file_lock                 | external->monitor |
| selinux_getprocattr               | external->monitor |
| selinux_file_fcntl                | external->monitor |
| selinux_msg_queue_associate       | external->monitor |
| selinux_kernel_module_request     | external->monitor |
| selinux_inode_rmdir               | external->monitor |
| selinux_socket_create             | external->monitor |
| selinux_umount                    | external->monitor |
| selinux_socket_getsockname        | external->monitor |
| selinux_task_stioprio             | external->monitor |
| selinux_task_kill                 | external->monitor |
| selinux_inode_link                | external->monitor |
| selinux_task_setscheduler         | external->monitor |
| selinux_shm_shmctl                | external->monitor |
| selinux_inode_listxattr           | external->monitor |
| selinux_socket_bind               | external->monitor |
| selinux_task_setpgid              | external->monitor |
| selinux_inode_removexattr         | external->monitor |
| selinux_mount                     | external->monitor |
| selinux_task_stetrlimit           | external->monitor |
| selinux_socket_recvmsg            | external->monitor |
| selinux_inode_mknod               | external->monitor |
| selinux_task_create               | external->monitor |
| selinux_sem_semop                 | external->monitor |
| selinux_sb_kern_mount             | external->monitor |
| selinux_inode_getattr             | external->monitor |
| selinux_task_movememory           | external->monitor |
| selinux_socket_connect            | external->monitor |
| selinux_syslog                    | external->monitor |
| selinux_inode_getsecctx           | external->monitor |
| selinux_sem_semctl                | external->monitor |
| selinux_socket_setsockopt         | external->monitor |
| selinux_capget                    | external->monitor |
| selinux_file_permission           | external->monitor |
| selinux_quota_on                  | external->monitor |
| selinux_file_mprotect             | external->monitor |
| selinux_sem_associate             | external->monitor |
| selinux_ipc_permission            | external->monitor |
| selinux_inode_readlink            | external->monitor |
| selinx_socket_shutdown            | external->monitor |
| selinux_msg_queue_alloc_security  | external->monitor |
| selinux_tun_dev_attack_queue      | external->monitor |
| selinux_msg_queue_msgctl          | external->monitor |
| selinux_secmark_relabel_packet    | external->monitor |
| selinux_shm_alloc_security        | external->monitor |
| selinux_sb_statfs                 | external->monitor |
| selinux_inode_setxattr            | external->monitor |
| selinux_inode_unlink              | external->monitor |
| selinux_tun_dev_open              | external->monitor |
| selinux_kernel_create_files_as    | external->monitor |
| selinux_inode_getxattr            | external->monitor |
| selinux_socket_getsockopt         | external->monitor |
| selinux_ptrace_access_check       | external->monitor |
| selinux_socket_listen             | external->monitor |
| selinux_task_getscheduler         | external->monitor |
| selinux_quotactl                  | external->monitor |
| selinux_socket_sendmsg            | external->monitor |
| selinux_socket_accept             | external->monitor |
| selinux_inode_setattr             | external->monitor |
| selinux_inode_getsecurity         | external->monitor |
| selinux_setprocattr               | external->monitor |
| selinux_task_getioprio            | external->monitor |
| selinux_inode_follow_link         | external->monitor |
| selinux_inode_mkdir               | external->monitor |
| selinux_inode_create              | external->monitor |
| selinux_vm_enough_memory          | external->monitor |
| selinux_msg_queue_msgsnd          | external->monitor |

|Hook Function                      |     Gap Flow      |
|-----------------------------------|-------------------| 
| selinux_file_open                 |  input->monitor   |
| selinux_file_send_sigiotask       |  input->monitor   |
| selinux_key_permission            |  input->monitor   |
| selinux_task_kill                 |  input->monitor   |
| selinux_socket_sock_rcv_skb       |  input->monitor   |
| selinux_xfrm_policy_lookup        |  input->monitor   |
| selinux_syslog                    |  input->monitor   |
| selinux_task_wait                 |  input->monitor   |
| selinux_xfrm_state_pol_flow_match |  input->monitor   |
| selinux_msg_queue_msgrcv          |  input->monitor   |
| selinux_capable                   |  input->monitor   |
| selinux_inode_getxattr            |  input->monitor   |
| selinux_socket_unix_may_send      |  input->monitor   |
| selinux_ptrace_traceme            |  input->monitor   |
| selinux_socket_unix_stream_connect|  input->monitor   |
| selinux_capset                    |  input->monitor   |


### Object Lookup

|Hook Function                      |      Gap Flow        |
|-----------------------------------|----------------------| 
| selinux_task_create               |  external->monitor   |
| selinux_task_wait                 |  external->monitor   |
| selinux_ptrace_traceme            |  external->monitor   |

|Hook Function                      |     Gap Flow      |
|-----------------------------------|-------------------|
| selinux_netlink_send              |  input->monitor   |
| selinux_xfrm_policy_delete        |  input->monitor   |
| selinux_file_ioctl                |  input->monitor   |
| selinux_inode_permission          |  input->monitor   |
| selinux_socket_getpeername        |  input->monitor   |
| selinux_file_receive              |  input->monitor   |
| selinux_inode_rename              |  input->monitor   |
| selinux_shm_shmat                 |  input->monitor   |
| selinux_task_getpgid              |  input->monitor   |
| selinux_task_setnice              |  input->monitor   |
| selinux_file_open                 |  input->monitor   |
| selinux_kernel_act_ac             |  input->monitor   |
| selinux_inode_symlink             |  input->monitor   |
| selinux_mmap_file                 |  input->monitor   |
| selinux_task_getsid               |  input->monitor   |
| selinux_sem_alloc_security        |  input->monitor   |
| selinux_set_mnt_opts              |  input->monitor   |
| selinux_file_lock                 |  input->monitor   |
| selinux_getprocattr               |  input->monitor   |
| selinux_file_fcntl                |  input->monitor   |
| selinux_msg_queue_associate       |  input->monitor   |
| selinux_inode_rmdir               |  input->monitor   |
| selinux_file_send_sigiotask       |  input->monitor   |
| selinux_umount                    |  input->monitor   |
| selinux_key_permission            |  input->monitor   |
| selinux_socket_getsockname        |  input->monitor   |
| selinux_task_setioprio            |  input->monitor   |
| selinux_task_kill                 |  input->monitor   |
| selinux_socket_sock_rcv_skb       |  input->monitor   |
| selinux_inode_link                |  input->monitor   |
| selinux_xfrm_state_delete         |  input->monitor   |
| selinux_task_setscheduler         |  input->monitor   |
| selinux_shm_shmctl                |  input->monitor   |
| selinux_inode_listxattr           |  input->monitor   |
| selinux_socket_bind               |  input->monitor   |
| selinux_task_setpgid              |  input->monitor   |
| selinux_inode_removexattr         |  input->monitor   |
| selinux_mount                     |  input->monitor   |
| selinux_task_setrlimit            |  input->monitor   |
| selinux_socket_recvmsg            |  input->monitor   |
| selinux_inode_mknod               |  input->monitor   |
| selinux_sem_semop                 |  input->monitor   |
| selinux_sb_kern_mount             |  input->monitor   |
| selinux_xfrm_policy_lookup        |  input->monitor   |
| selinux_inode_getattr             |  input->monitor   |
| selinux_task_movememory           |  input->monitor   |
| selinux_xfrm_state_alloc          |  input->monitor   |
| selinux_socket_connect            |  input->monitor   |
| selinux_sem_semctl                |  input->monitor   |
| selinux_socket_setsockopt         |  input->monitor   |
| selinux_capget                    |  input->monitor   |
| selinux_file_permission           |  input->monitor   |
| selinux_xfrm_state_pol_flow_match |  input->monitor   |
| selinux_msg_queue_msgrcv          |  input->monitor   |
| selinux_quota_on                  |  input->monitor   |
| selinux_file_mprotect             |  input->monitor   |
| selinux_sem_associate             |  input->monitor   |
| selinux_ipc_permission            |  input->monitor   |
| selinux_inode_readlink            |  input->monitor   |
| selinux_socket_shutdown           |  input->monitor   |
| selinux_msg_queue_alloc_security  |  input->monitor   |
| selinux_tun_dev_attach_queue      |  input->monitor   |
| selinux_msg_queue_msgctl          |  input->monitor   |
| selinux_secmark_relabel_packet    |  input->monitor   |
| selinux_xfrm_policy_alloc         |  input->monitor   |
| selinux_shm_alloc_security        |  input->monitor   |
| selinux_sb_statfs                 |  input->monitor   |
| selinux_inode_setxattr            |  input->monitor   |
| selinux_inode_unlink              |  input->monitor   |
| selinux_tun_dev_open              |  input->monitor   |
| selinux_kernel_create_files_as    |  input->monitor   |
| selinux_inode_getaxattr           |  input->monitor   |
| selinux_socket_unix_may_send      |  input->monitor   |
| selinux_socket_getsockopt         |  input->monitor   |
| selinux_ptrace_access_check       |  input->monitor   |
| selinux_socket_listen             |  input->monitor   |
| selinux_unix_stream_connect       |  input->monitor   |
| selinux_task_getscheduler         |  input->monitor   |
| selinux_quotactl                  |  input->monitor   |
| selinux_socket_sendmsg            |  input->monitor   |
| selinux_socket_accept             |  input->monitor   |
| selinux_capset                    |  input->monitor   |
| selinux_inode_setattr             |  input->monitor   |
| selinux_setprocattr               |  input->monitor   |
| selinux_task_getioprio            |  input->monitor   |
| selinux_inode_follow_link         |  input->monitor   |
| selinux_inode_mkdir               |  input->monitor   |
| selinux_inode_create              |  input->monitor   |
| selinux_msg_queue_msgsnd          |  input->monitor   |
| selinux_socket_connect            |  input->monitor   |
| selinux_socket_bind               |  input->monitor   |


### Creation
|Hook Function                      |  Source              |  Gap Flow |
|-----------------------------------|----------------------|-----------|
|1. selinux_tun_dev_create          | tsec->sid            | sbj->obj  |
|2. selinux_tun_dev_open            | tsec->sid            | sbj->obj  |
|3. selinux_sem_alloc_security      | tsec->sid            | sbj->obj  |
|4. selinux_shm_alloc_security      | tsec->sid            | sbj->obj  |
|5. selinux_msg_queue_alloc_security| tsec->sid            | sbj->obj  |
|6. selinux_task_kill               | tsec->sid            | sbj->obj  |
|7. selinux_task_create             | tsec->sid            | sbj->obj  |
|8. selinux_socket_create           | tsec->sockcreate_sid | sbj->obj  |

Cases 1-7 make calls to avc_has_perm in their respective hook functions. There is no helper function used between all functions. Endorsers need to be placed within these hook functions individually. The endorsement requires recording the subject security label that is stored in current's "task_security" structure in the "sid" field. Before respective calls to avc_has_perm are performed, check the equality of the recorded value with the object security label argument being passed to avc_has_perm. One endorser for each case.

Case #8 is the same as 1-7, except the endorser is recording the sockcreate_sid field of current's task_security structure, similarly checking the equality with the passed object security label to avc_has_perm. One endorser for this case.



|Hook Function                      |  Source              |  Gap Flow |
|-----------------------------------|----------------------|-----------|
|9. selinux_inode_create            |  tsec->create_sid    | sbj->obj  |
|10. selinux_inode_symlink          |  tsec->create_sid    | sbj->obj  |
|11. selinux_inode_mkdir            |  tsec->create_sid    | sbj->obj  |
|12. selinux_inode_mknod            |  tsec->create_sid    | sbj->obj  |
|13. selinux_file_fcntl             |    cred->sid         | sbj->obj  |

Cases #9-12 represent hooks that handle creating file system objects. All hook functions above rely on a common function "may_create" which can serve as a location to place 1 endorser to cover all of these cases. We will want to record current's value of "tsec->create_sid" and check that the value passed as the object sink argument in avc_has_perm matches the recorded value.

Case #13 does not rely on the common function "may_create". The process of endorsement is the same as above except the source value being recorded is "cred->sid". A single endorser is necessary for this case.


|Hook Function                      |  Source              |  Gap Flow |
|-----------------------------------|----------------------|-----------|
|13. selinux_vm_enough_memory       |     cred->sid        | sbj->obj  |  
|14. selinux_file_mprotect          |     cred->sid        | sbj->obj  | 
|15. selinux_mmap_addr              |     tsec->sid        | sbj->obj  | 
|16. selinux_mmap_file              |     tsec->sid        | sbj->obj  | 

No common function between these cases. Cases 13-16 will have their own endorser to check that the subject label from either the credential or the task_security struct matches the value passed as the object label in calls to avc_has_perm.



|Hook Function                      |  Source                    |  Gap Flow | Sink Line # | Comments            |
|-----------------------------------|----------------------------|-----------|-------------|---------------------|
|17. selinux_socket_sock_rcv_skb    | secattr->attr.secid        | sbj->obj  |             | net label           |
|17. selinux_socket_sock_rcv_skb    | secattr->cache->data       | sbj->obj  |             | net label           |
|17. selinux_socket_sock_rcv_skb    | skb->sp->xvec[i]->security | sbj->obj  |             | xfrm value          |


Case #17 is slightly more complicated as a security label can be pulled from 1 of 3 locations, so all three locations must be tracked. We can check that the security label matches one of these 3 locations at the sink.

> "Developers did not leverage the socket create sid within the task security struct as this is not a socket
   in the traditional sense. This socket is private and only accessible by the kernel"

<br></p>



### Use Subject Metadata

|Hook Function                      |  Source              |  Gap Flow |
|-----------------------------------|----------------------|-----------|
|1. selinux_inode_getsecctx         |     cred->sid        | sbj->obj  |  
|2. selinux_file_ioctl              |     cred->sid        | sbj->obj  | 
|3. selinux_inode_getsecurity       |     cred->sid        | sbj->obj  | 
|4. selinux_capable                 |     cred->sid        | sbj->obj  | 
|5. selinux_capset                  |     cred->sid        | sbj->obj  |

Cases #1-4 represent capability hooks. These hook functions will pass the subject label as an object label when checking if a subject has appropriate capabilities. All hook functions above call cred_has_capability, so a single endorser can be placed to handle all of these cases.

Case #5 is slightly different and will call avc_has_perm directly. So we need a single endorser for this case.

|Hook Function                      |  Source              |  Gap Flow |
|-----------------------------------|----------------------|-----------|
|6. selinux_sb_kern_mount           |     cred->sid        | sbj->obj  |
|7. selinux_set_mnt_opts            |     cred->sid        | sbj->obj  |

Cases 6 and 7 represent mounting functions. Mounting functions have an option to relabel a superblock, which requires a check to see if the user has sufficient permissions. The hook will perform two checks, the first to see if the subject has permissions to relabel and a second check file associations. Hook "selinux_sb_kern_mount" calls "selinux_set_mnt_opts", so a single endorser can be placed to handle these cases.


### Multiple Authorization

### Operation Selection


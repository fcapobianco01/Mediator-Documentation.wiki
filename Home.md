## SELinux


### Subject Lookup

|Hook Function                      |     Gap Flow      |
|-----------------------------------|-------------------| 
| selinux_netlink_send              | external->monitor |                         
|               | external->monitor |
|               | external->monitor |
|               | external->monitor |
|               | external->monitor |
|               | external->monitor |
|               | external->monitor |
|               | external->monitor |
|               | external->monitor |
|               | external->monitor |
|               | external->monitor |
|               | external->monitor |
|               | external->monitor |
|               | external->monitor |
|               | external->monitor |
selinux_file_ioctl x2
selinux_inode_permission x2
selinux_socket_getpeername
selinux_file_receive x2
selinux_inode_rename x5
selinux_shm_shmat
selinux_task_getpgid
selinux_kernel_act_as
selinux_inode_symlink x3
selinux_mmap_file x3
selinux_task_getsid
selinux_sem_alloc_security
selinux_set_mnt_opts x3
selinux_shm_associate
selinux_file_lock x2
selinux_getprocattr
selinux_file_fcntl x2
selinux_msg_queue_associate
selinux_kernel_module_request
selinux_inode_rmdir x2
selinux_socket_create
selinux_umount
selinux_socket_getsockname
selinux_task_stioprio
selinux_task_kill
selinux_inode_link x2
selinux_task_setscheduler
selinux_shm_shmctl x2
selinux_inode_listxattr
selinux_socket_bind
selinux_task_setpgid
selinux_inode_removexattr
selinux_mount x2
selinux_task_stetrlimit
selinux_socket_recvmsg
selinux_inode_mknod x3
selinux_task_create
selinux_sem_semop
selinux_sb_kern_mount x4
selinux_inode_getattr
selinux_task_movememory
selinux_socket_connect
selinux_syslog
selinux_inode_getsecctx x2
selinux_sem_semctl x2
selinux_socket_setsockopt
selinux_capget
selinux_file_permission x2
selinux_quota_on
selinux_file_mprotect x6
selinux_sem_associate
selinux_ipc_permission
selinux_inode_readlink
selinx_socket_shutdown
selinux_msg_queue_alloc_security
selinux_tun_dev_attack_queue
selinux_msg_queue_msgctl x2
selinux_secmark_relabel_packet
selinux_shm-alloc_security
selinux_sb_statfs
selinux_inode_setxattr x3
selinux_inode_unlink x2
selinux_tun_dev_open x2
selinux_kernel_create_files_as
selinux_inode_getxattr
selinux_socket_getsockopt
selinux_ptrace_access_check x2
selinux_socket_listen
selinux_task_getscheduler
selinux_quotactl
selinux_socket_sendmsg
selinux_socket_accept
selinux_inode_setattr
selinux_inode_getsecurity x2
selinux_setprocattr
selinux_task_getioprio
selinux_inode_follow_link
selinux_inode_mkdir x3
selinux_inode_create x3
selinux_vm_enough_memory x2
selinux_msg_queue_msgsnd x2

<!--EndFragment-->
</body>
</html>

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


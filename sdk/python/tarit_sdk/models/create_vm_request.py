from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, TypeVar, cast
from uuid import UUID

from attrs import define as _attrs_define

from ..types import UNSET, Unset

if TYPE_CHECKING:
    from ..models.create_vm_request_egress import CreateVmRequestEgress
    from ..models.create_vm_request_env import CreateVmRequestEnv
    from ..models.create_vm_request_labels import CreateVmRequestLabels
    from ..models.vm_volume_attachment_request import VmVolumeAttachmentRequest


T = TypeVar("T", bound="CreateVmRequest")


@_attrs_define
class CreateVmRequest:
    """All fields optional; defaults come from node configuration. Persistent block attachments are explicit, ordered after
    the root disk, exact-host constrained for local_block, and remain external across snapshot/hibernate operations.

        Attributes:
            id (UUID | Unset): Optional VM id; generated when omitted. A create with the id of an existing VM is refused
                with 409. Ids of deleted VMs stay reserved for TARIT_STOPPED_VM_RETENTION_HOURS (24 by default).
            boot_memory_mib (int | Unset): Fixed boot RAM for new virtio-mem templates. memory_mib is the fully reserved
                maximum and must be larger and 128-MiB aligned.
            memory_mib (int | Unset):  Default: 256.
            vcpus (int | Unset):  Default: 1.
            kernel_path (str | Unset):
            image (str | Unset):
            rootfs_path (str | Unset):
            cmdline (str | Unset):
            volumes (list[VmVolumeAttachmentRequest] | Unset):
            egress (CreateVmRequestEgress | Unset): Egress policy applied as the VM is created, in the same form as PATCH
                /v1/egress/vm/{id}, host names included. Without one, a networked VM can reach nothing. Invalid policies are
                rejected before anything is created; if the policy cannot be applied, the VM is removed and the create fails.
            idle_timeout_secs (int | Unset): Hibernate the VM once nothing has used it for this many seconds; it wakes on
                the next request. Never, when absent. See `PUT /v1/vms/{id}/idle-policy`.
            secrets (list[str] | Unset): Names of the tenant's secrets the egress proxy adds to the VM's HTTPS requests, as
                with
                `PUT /v1/vms/{id}/secrets`. The create fails, and leaves no VM, if they cannot be bound.
                Secrets are kept per node, so a create with secrets is never placed on another node:
                it gets `429` when this one is full and `409` when its volumes are on another host.
            egress_exit (str | Unset): The named egress exit the VM's traffic leaves from, as with `PUT /v1/vms/{id}/egress-
                exit`.
            env (CreateVmRequestEnv | Unset): Environment variables for every command and shell in the VM, as with `PUT
                /v1/vms/{id}/env`.
            labels (CreateVmRequestLabels | Unset): Labels to find the VM by, as with `PUT /v1/vms/{id}/labels`.
            record (bool | Unset): Record the VM's commands, shells and file operations, as with `PUT
                /v1/vms/{id}/recording`. Default: False.
            warm_only (bool | Unset): Take a VM that waits in the warm pool of the node that receives this request, or
                refuse at
                once with `429` and code `no_warm_vm`, creating nothing. The request is not forwarded to
                another node. A request with `id`, `volumes` or `egress_exit` is always refused, as a warm VM
                cannot be given them.
                 Default: False.
    """

    id: UUID | Unset = UNSET
    boot_memory_mib: int | Unset = UNSET
    memory_mib: int | Unset = 256
    vcpus: int | Unset = 1
    kernel_path: str | Unset = UNSET
    image: str | Unset = UNSET
    rootfs_path: str | Unset = UNSET
    cmdline: str | Unset = UNSET
    volumes: list[VmVolumeAttachmentRequest] | Unset = UNSET
    egress: CreateVmRequestEgress | Unset = UNSET
    idle_timeout_secs: int | Unset = UNSET
    secrets: list[str] | Unset = UNSET
    egress_exit: str | Unset = UNSET
    env: CreateVmRequestEnv | Unset = UNSET
    labels: CreateVmRequestLabels | Unset = UNSET
    record: bool | Unset = False
    warm_only: bool | Unset = False

    def to_dict(self) -> dict[str, Any]:
        id: str | Unset = UNSET
        if not isinstance(self.id, Unset):
            id = str(self.id)

        boot_memory_mib = self.boot_memory_mib

        memory_mib = self.memory_mib

        vcpus = self.vcpus

        kernel_path = self.kernel_path

        image = self.image

        rootfs_path = self.rootfs_path

        cmdline = self.cmdline

        volumes: list[dict[str, Any]] | Unset = UNSET
        if not isinstance(self.volumes, Unset):
            volumes = []
            for volumes_item_data in self.volumes:
                volumes_item = volumes_item_data.to_dict()
                volumes.append(volumes_item)

        egress: dict[str, Any] | Unset = UNSET
        if not isinstance(self.egress, Unset):
            egress = self.egress.to_dict()

        idle_timeout_secs = self.idle_timeout_secs

        secrets: list[str] | Unset = UNSET
        if not isinstance(self.secrets, Unset):
            secrets = self.secrets

        egress_exit = self.egress_exit

        env: dict[str, Any] | Unset = UNSET
        if not isinstance(self.env, Unset):
            env = self.env.to_dict()

        labels: dict[str, Any] | Unset = UNSET
        if not isinstance(self.labels, Unset):
            labels = self.labels.to_dict()

        record = self.record

        warm_only = self.warm_only

        field_dict: dict[str, Any] = {}

        field_dict.update({})
        if id is not UNSET:
            field_dict["id"] = id
        if boot_memory_mib is not UNSET:
            field_dict["boot_memory_mib"] = boot_memory_mib
        if memory_mib is not UNSET:
            field_dict["memory_mib"] = memory_mib
        if vcpus is not UNSET:
            field_dict["vcpus"] = vcpus
        if kernel_path is not UNSET:
            field_dict["kernel_path"] = kernel_path
        if image is not UNSET:
            field_dict["image"] = image
        if rootfs_path is not UNSET:
            field_dict["rootfs_path"] = rootfs_path
        if cmdline is not UNSET:
            field_dict["cmdline"] = cmdline
        if volumes is not UNSET:
            field_dict["volumes"] = volumes
        if egress is not UNSET:
            field_dict["egress"] = egress
        if idle_timeout_secs is not UNSET:
            field_dict["idle_timeout_secs"] = idle_timeout_secs
        if secrets is not UNSET:
            field_dict["secrets"] = secrets
        if egress_exit is not UNSET:
            field_dict["egress_exit"] = egress_exit
        if env is not UNSET:
            field_dict["env"] = env
        if labels is not UNSET:
            field_dict["labels"] = labels
        if record is not UNSET:
            field_dict["record"] = record
        if warm_only is not UNSET:
            field_dict["warm_only"] = warm_only

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        from ..models.create_vm_request_egress import CreateVmRequestEgress  # noqa: PLC0415
        from ..models.create_vm_request_env import CreateVmRequestEnv  # noqa: PLC0415
        from ..models.create_vm_request_labels import CreateVmRequestLabels  # noqa: PLC0415
        from ..models.vm_volume_attachment_request import VmVolumeAttachmentRequest  # noqa: PLC0415

        d = dict(src_dict)
        _id = d.pop("id", UNSET)
        id: UUID | Unset
        if isinstance(_id, Unset):
            id = UNSET
        else:
            id = UUID(_id)

        boot_memory_mib = d.pop("boot_memory_mib", UNSET)

        memory_mib = d.pop("memory_mib", UNSET)

        vcpus = d.pop("vcpus", UNSET)

        kernel_path = d.pop("kernel_path", UNSET)

        image = d.pop("image", UNSET)

        rootfs_path = d.pop("rootfs_path", UNSET)

        cmdline = d.pop("cmdline", UNSET)

        _volumes = d.pop("volumes", UNSET)
        volumes: list[VmVolumeAttachmentRequest] | Unset = UNSET
        if _volumes is not UNSET:
            volumes = []
            for volumes_item_data in _volumes:
                volumes_item = VmVolumeAttachmentRequest.from_dict(volumes_item_data)

                volumes.append(volumes_item)

        _egress = d.pop("egress", UNSET)
        egress: CreateVmRequestEgress | Unset
        if isinstance(_egress, Unset):
            egress = UNSET
        else:
            egress = CreateVmRequestEgress.from_dict(_egress)

        idle_timeout_secs = d.pop("idle_timeout_secs", UNSET)

        secrets = cast(list[str], d.pop("secrets", UNSET))

        egress_exit = d.pop("egress_exit", UNSET)

        _env = d.pop("env", UNSET)
        env: CreateVmRequestEnv | Unset
        if isinstance(_env, Unset):
            env = UNSET
        else:
            env = CreateVmRequestEnv.from_dict(_env)

        _labels = d.pop("labels", UNSET)
        labels: CreateVmRequestLabels | Unset
        if isinstance(_labels, Unset):
            labels = UNSET
        else:
            labels = CreateVmRequestLabels.from_dict(_labels)

        record = d.pop("record", UNSET)

        warm_only = d.pop("warm_only", UNSET)

        create_vm_request = cls(
            id=id,
            boot_memory_mib=boot_memory_mib,
            memory_mib=memory_mib,
            vcpus=vcpus,
            kernel_path=kernel_path,
            image=image,
            rootfs_path=rootfs_path,
            cmdline=cmdline,
            volumes=volumes,
            egress=egress,
            idle_timeout_secs=idle_timeout_secs,
            secrets=secrets,
            egress_exit=egress_exit,
            env=env,
            labels=labels,
            record=record,
            warm_only=warm_only,
        )

        return create_vm_request

# Kubernetes Lab integration contract

This document defines the ownership boundary between `klab` and the `kubernetes-lab` repository.

- `klab` owns node provisioning, host prerequisites, CRI-O/crun, GPU runtime integration, the NVIDIA RuntimeClass and the NVIDIA device-plugin bootstrap Helm extension.
- `klab.yaml` describes the nodes, and klab generates the k0sctl configuration from it. Without a `klab.yaml`, `k0sctl.yaml` is the only node inventory and bootstrap configuration.
- The GitOps repository owns application/platform workloads. Do not declare a second NVIDIA device-plugin HelmRelease through Flux.

## NVIDIA device plugin

The release snapshot uses the latest stable NVIDIA device-plugin chart/app `0.20.2`. The official [`v0.20.2` CDI guide](https://github.com/NVIDIA/k8s-device-plugin/blob/v0.20.2/docs/cdi.md) documents `runtimeClassName=nvidia`, `nvidiaDriverRoot=/`, and `deviceListStrategy=cdi-annotations`.

The effective values managed by klab are:

```yaml
image:
  tag: v0.20.2
runtimeClassName: nvidia
nvidiaDriverRoot: /
deviceListStrategy: cdi-annotations
failOnInitError: true
nfd:
  enabled: false
gfd:
  enabled: false
affinity: {}
nodeSelector:
  nvidia.com/gpu.present: "true"
resources:
  requests:
    cpu: 10m
    memory: 64Mi
  limits:
    memory: 256Mi
```

The CRI-O host runtime must be CDI-enabled, and the NVIDIA runtime handler must be installed as a non-default runtime. CRI-O's normal default remains `crun`. The `nvidia` Kubernetes RuntimeClass targets that handler. GPU-consuming utility pods must also use the `nvidia` RuntimeClass.

## Host integration

- Native Linux NVIDIA: require a working vendor driver and `nvidia-smi -L` before installing the NVIDIA Container Toolkit. Generate `/etc/cdi/nvidia.yaml` and maintain it through the NVIDIA CDI refresh service.
- WSL2 NVIDIA: use the Windows-provided driver. Require `/dev/dxg` and a working `nvidia-smi`. Never install a Linux kernel/display driver inside WSL. Runtime mode `auto` uses JIT-CDI, so klab does not write a persistent CDI YAML.
- CRI-O is configured with `cdi_spec_dirs = ["/etc/cdi", "/var/run/cdi"]` and the `nvidia` runtime handler. CDI is enabled by the native CRI-O implementation; there is no `enable_cdi` key.
- klab labels NVIDIA nodes `nvidia.com/gpu.present=true` and installs exactly one device-plugin release, selected onto those labelled nodes. CPU-only nodes do not get NVIDIA packages, labels or plugin enablement.
- Dedicated GPU workers carry the taint `nvidia.com/gpu=present:NoSchedule`, managed through k0sctl `taints.apply`. The `nvidia` RuntimeClass adds the matching toleration and node selector to every pod that uses it.
- klab waits for the extended resource `nvidia.com/gpu` and then runs a short-lived one-GPU pod using `runtimeClassName: nvidia` and `nvidia-smi -L`. The pod is removed after the check.

The device plugin is not duplicated in Flux. Its lifecycle is owned by the native k0s Helm extension that klab maintains.
